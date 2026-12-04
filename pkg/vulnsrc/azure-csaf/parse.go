package azurecsaf

import (
	"fmt"
	"strings"

	rpmversion "github.com/knqyf263/go-rpm-version"

	"github.com/aquasecurity/trivy-db/pkg/log"
)

const (
	productPrefix = "azl4"
	releaseSuffix = "." + productPrefix
)

// product is an Azure Linux 4.0 build from a product name.
type product struct {
	pkgName string
	version string
}

// parseProductName parses a product name such as "azl4 kernel 0:6.18.57-1.12.azl4".
// MSRC uses source package names.
// The "<" prefix of a range, such as "<azl4 kernel 0:6.18.57-1.12.azl4", is dropped,
// because a known_affected range and a known_affected build give the same advisory.
func parseProductName(name string) (product, error) {
	fields := strings.Fields(strings.TrimPrefix(name, "<"))
	if len(fields) != 3 || fields[0] != productPrefix {
		return product{}, fmt.Errorf("unexpected product name %q", name)
	}

	ver, err := normalizeVersion(fields[2])
	if err != nil {
		return product{}, fmt.Errorf("product name %q: %w", name, err)
	}
	return product{
		pkgName: fields[1],
		version: ver,
	}, nil
}

// parseVendorFix returns the version at the start of vendor_fix details,
// such as "0:6.18.62-1.1.azl4:Security Update:https://...".
func parseVendorFix(details string) (string, error) {
	fields := strings.Split(details, ":")
	i := 0
	for i < len(fields)-1 && isNumber(fields[i]) {
		i++
	}
	ver, err := normalizeVersion(strings.Join(fields[:i+1], ":"))
	if err != nil {
		return "", fmt.Errorf("vendor_fix details %q: %w", details, err)
	}
	return ver, nil
}

// normalizeVersion fixes the malformed vendor_fix versions, which have a doubled epoch such as "0:1:30.2-17.azl4"
// or a doubled suffix such as "0:1:4.8.7-84.azl4.azl4".
// The last epoch and one suffix are kept, and the result then equals the fixed product.
// The epoch is kept as MSRC gives it, "0:" included, as pkg/vulnsrc/azure keeps it for OVAL versions.
func normalizeVersion(ver string) (string, error) {
	fields := strings.Split(ver, ":")
	evr := fields[len(fields)-1]
	if evr == "" || !isDigit(evr[0]) {
		return "", fmt.Errorf("invalid version %q", ver)
	}
	for strings.HasSuffix(evr, releaseSuffix+releaseSuffix) {
		evr = strings.TrimSuffix(evr, releaseSuffix)
	}

	epochs := fields[:len(fields)-1]
	if len(epochs) == 0 {
		return evr, nil
	}
	for _, epoch := range epochs {
		if !isNumber(epoch) {
			return "", fmt.Errorf("invalid epoch in %q", ver)
		}
	}
	return epochs[len(epochs)-1] + ":" + evr, nil
}

// higherVersion returns the higher of two versions of one package and warns when both are set and differ.
// MSRC gives one fixed product and one vendor_fix per package, so this is not expected.
func higherVersion(logger *log.Logger, pkgName, current, ver string) string {
	if current == "" || current == ver {
		return ver
	}
	logger.Warn("Package has more than one fixed version, using the higher one",
		log.String("package_name", pkgName), log.String("version", current), log.String("other_version", ver))
	if rpmversion.NewVersion(current).LessThan(rpmversion.NewVersion(ver)) {
		return ver
	}
	return current
}

func isNumber(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) == -1
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}
