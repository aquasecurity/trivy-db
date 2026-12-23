package alma

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	version "github.com/knqyf263/go-rpm-version"
	"github.com/samber/oops"
	bolt "go.etcd.io/bbolt"

	"github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/log"
	"github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/utils"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/bucket"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
)

const almaDir = "alma"

var (
	source = types.DataSource{
		ID:   vulnerability.Alma,
		Name: "AlmaLinux Product Errata",
		URL:  "https://errata.almalinux.org/",
	}
)

type PutInput struct {
	PlatformName string
	CveID        string
	Vuln         types.VulnerabilityDetail
	Advisories   map[string]types.Advisories
	Erratum      Erratum // for extensibility, not used in trivy-db
}

type DB interface {
	db.Operation
	db.Getter
	Put(*bolt.Tx, PutInput) error
}

type VulnSrc struct {
	DB     // Those who want to customize Trivy DB can override put/get methods.
	logger *log.Logger
}

// Alma implements the DB interface
type Alma struct {
	db.Operation
}

func NewVulnSrc() *VulnSrc {
	return &VulnSrc{
		DB:     &Alma{Operation: db.Config{}},
		logger: log.WithPrefix("alma"),
	}
}

func (vs *VulnSrc) Name() types.SourceID {
	return source.ID
}

func (vs *VulnSrc) Update(dir string) error {
	rootDir := filepath.Join(dir, "vuln-list", almaDir)
	eb := oops.In("alma").With("root_dir", rootDir)

	errata, err := vs.parse(rootDir)
	if err != nil {
		return eb.Wrap(err)
	}
	if err = vs.put(errata); err != nil {
		return eb.Wrapf(err, "put error")
	}

	return nil
}

// parse parses all the advisories from Alma Linux.
func (vs *VulnSrc) parse(rootDir string) (map[string][]Erratum, error) {
	errata := map[string][]Erratum{}
	err := utils.FileWalk(rootDir, func(r io.Reader, path string) error {
		eb := oops.With("file_path", path)

		var erratum Erratum
		if err := json.NewDecoder(r).Decode(&erratum); err != nil {
			return eb.Wrapf(err, "json decode error")
		}

		dirs := strings.Split(path, string(filepath.Separator))
		if len(dirs) < 3 {
			vs.logger.Warn("Invalid path", log.FilePath(path))
			return nil
		}

		majorVer := dirs[len(dirs)-3]
		errata[majorVer] = append(errata[majorVer], erratum)
		return nil
	})
	if err != nil {
		return nil, oops.Wrapf(err, "walk error")
	}

	return errata, nil
}

func (vs *VulnSrc) put(errataVer map[string][]Erratum) error {
	err := vs.BatchUpdate(func(tx *bolt.Tx) error {
		for majorVer, errata := range errataVer {
			platformName := bucket.NewAlma(majorVer).Name()
			eb := oops.With("platform", platformName).With("major_version", majorVer)
			if err := vs.PutDataSource(tx, platformName, source); err != nil {
				return eb.Wrapf(err, "failed to put data source")
			}

			if err := vs.commit(tx, platformName, errata); err != nil {
				return eb.Wrapf(err, "commit error")
			}
		}
		return nil
	})
	if err != nil {
		return oops.Wrapf(err, "db batch update error")
	}
	return nil
}

func (vs *VulnSrc) commit(tx *bolt.Tx, platformName string, errata []Erratum) error {
	savedInputs := map[string]PutInput{}
	for _, erratum := range errata {
		var references []string
		for _, ref := range erratum.References {
			if ref.Type != "cve" {
				references = append(references, ref.Href)
			}
		}

		for _, ref := range erratum.References {
			if ref.Type != "cve" {
				continue
			}

			cveID := ref.ID
			input, exists := savedInputs[cveID]
			if !exists {
				input = PutInput{
					PlatformName: platformName,
					CveID:        cveID,
					Advisories:   map[string]types.Advisories{},
					Erratum:      erratum, // For Trivy Premium
				}
			}

			for _, pkg := range erratum.Pkglist.Packages {
				pkgName := pkg.Name
				if erratum.Pkglist.Module.Name != "" && erratum.Pkglist.Module.Stream != "" {
					pkgName = fmt.Sprintf("%s:%s::%s", erratum.Pkglist.Module.Name, erratum.Pkglist.Module.Stream, pkg.Name)
				}

				ver := utils.ConstructVersion(pkg.Epoch, pkg.Version, pkg.Release)
				mergePkgAdvisory(input.Advisories, pkgName, pkg.Arch, ver, erratum.UpdateinfoID)
			}

			if len(input.Advisories) == 0 {
				continue
			}

			if !exists {
				input.Vuln = types.VulnerabilityDetail{
					Severity:    generalizeSeverity(erratum.Severity),
					Title:       erratum.Title,
					Description: erratum.Description,
					References:  references,
				}
			} else {
				for _, r := range references {
					if !slices.Contains(input.Vuln.References, r) {
						input.Vuln.References = append(input.Vuln.References, r)
					}
				}
			}

			savedInputs[cveID] = input
		}
	}

	for _, input := range savedInputs {
		if err := vs.Put(tx, input); err != nil {
			return oops.With("vuln_id", input.CveID).With("platform", platformName).Wrapf(err, "db put error")
		}
	}
	return nil
}

func mergePkgAdvisory(advisories map[string]types.Advisories, pkgName, arch, fixedVer, vendorID string) {
	adv, ok := advisories[pkgName]
	if !ok {
		advisories[pkgName] = types.Advisories{
			// Save "0.0.0" for non-x86_64/noarch to avoid false positives on older Trivy versions.
			FixedVersion: fixedVersion("0.0.0", fixedVer, arch),
			Entries:      []types.Advisory{newAdvisoryEntry(fixedVer, arch, vendorID)},
		}
		return
	}

	adv.FixedVersion = fixedVersion(adv.FixedVersion, fixedVer, arch)

	// Keep the lowest fixed version per (package, arch) so duplicate module entries
	// for the same architecture do not introduce false positives.
	for i, existing := range adv.Entries {
		if !slices.Contains(existing.Arches, arch) {
			continue
		}
		if version.NewVersion(fixedVer).LessThan(version.NewVersion(existing.FixedVersion)) {
			adv.Entries[i].Arches = slices.DeleteFunc(adv.Entries[i].Arches, func(a string) bool {
				return a == arch
			})
			if len(adv.Entries[i].Arches) == 0 {
				adv.Entries = slices.Delete(adv.Entries, i, i+1)
			}
			break
		}
		if fixedVer == existing.FixedVersion && vendorID != "" && !slices.Contains(existing.VendorIDs, vendorID) {
			adv.Entries[i].VendorIDs = append(adv.Entries[i].VendorIDs, vendorID)
		}
		advisories[pkgName] = adv
		return
	}

	if i := slices.IndexFunc(adv.Entries, func(entry types.Advisory) bool {
		return entry.FixedVersion == fixedVer
	}); i >= 0 {
		if !slices.Contains(adv.Entries[i].Arches, arch) {
			adv.Entries[i].Arches = append(adv.Entries[i].Arches, arch)
		}
		if vendorID != "" && !slices.Contains(adv.Entries[i].VendorIDs, vendorID) {
			adv.Entries[i].VendorIDs = append(adv.Entries[i].VendorIDs, vendorID)
		}
	} else {
		adv.Entries = append(adv.Entries, newAdvisoryEntry(fixedVer, arch, vendorID))
	}

	advisories[pkgName] = adv
}

func newAdvisoryEntry(fixedVer, arch, vendorID string) types.Advisory {
	entry := types.Advisory{
		FixedVersion: fixedVer,
		Arches:       []string{arch},
	}
	if vendorID != "" {
		entry.VendorIDs = []string{vendorID}
	}
	return entry
}

func fixedVersion(prevVersion, newVersion, arch string) string {
	if arch != "x86_64" && arch != "noarch" {
		return prevVersion
	}
	if prevVersion == "0.0.0" || version.NewVersion(newVersion).LessThan(version.NewVersion(prevVersion)) {
		return newVersion
	}
	return prevVersion
}

func (a *Alma) Put(tx *bolt.Tx, input PutInput) error {
	if err := a.PutVulnerabilityDetail(tx, input.CveID, source.ID, input.Vuln); err != nil {
		return oops.Wrapf(err, "failed to save vulnerability detail")
	}

	// for optimization
	if err := a.PutVulnerabilityID(tx, input.CveID); err != nil {
		return oops.Wrapf(err, "failed to save vulnerability ID")
	}

	for pkgName, advisory := range input.Advisories {
		for _, entry := range advisory.Entries {
			sort.Strings(entry.Arches)
			sort.Strings(entry.VendorIDs)
		}
		if err := a.PutAdvisoryDetail(tx, input.CveID, pkgName, []string{input.PlatformName}, advisory); err != nil {
			return oops.Wrapf(err, "failed to save advisory")
		}
	}
	return nil
}

func (a *Alma) Get(params db.GetParams) ([]types.Advisory, error) {
	eb := oops.In("alma").With("release", params.Release).With("package_name", params.PkgName).With("arch", params.Arch)
	platformName := bucket.NewAlma(params.Release).Name()
	rawAdvisories, err := a.ForEachAdvisory([]string{platformName}, params.PkgName)
	if err != nil {
		return nil, eb.Wrapf(err, "unable to iterate advisories")
	}

	var advisories []types.Advisory
	for vulnID, v := range rawAdvisories {
		var adv types.Advisories
		if err = json.Unmarshal(v.Content, &adv); err != nil {
			return nil, eb.With("vuln_id", vulnID).Wrapf(err, "json unmarshal error")
		}

		// For backward compatibility with older trivy-db schemas without entries.
		if len(adv.Entries) == 0 {
			advisories = append(advisories, types.Advisory{
				VulnerabilityID: vulnID,
				FixedVersion:    adv.FixedVersion,
				DataSource:      &v.Source,
				Custom:          adv.Custom,
			})
			continue
		}

		for _, entry := range adv.Entries {
			if !slices.Contains(entry.Arches, params.Arch) {
				continue
			}
			entry.VulnerabilityID = vulnID
			entry.DataSource = &v.Source
			advisories = append(advisories, entry)
		}
	}

	return advisories, nil
}

func generalizeSeverity(severity string) types.Severity {
	switch strings.ToLower(severity) {
	case "low":
		return types.SeverityLow
	case "moderate":
		return types.SeverityMedium
	case "important":
		return types.SeverityHigh
	case "critical":
		return types.SeverityCritical
	}
	return types.SeverityUnknown
}
