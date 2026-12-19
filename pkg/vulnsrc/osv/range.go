package osv

import (
	"fmt"
	"strings"

	mvn "github.com/masahiro331/go-mvn-version"
	"github.com/samber/oops"

	"github.com/aquasecurity/go-gem-version"
	npm "github.com/aquasecurity/go-npm-version/pkg"
	pep440 "github.com/aquasecurity/go-pep440-version"
	"github.com/aquasecurity/go-version/pkg/semver"
	"github.com/aquasecurity/go-version/pkg/version"
)

type VersionRange interface {
	Contains(ver string) (bool, error)
	String() string
	SetFixed(fixed string)
	SetLastAffected(lastAffected string)
}

func NewVersionRange(ecosystem, from string) VersionRange {
	vr := &versionRange{from: from}
	ecoStr := strings.ToLower(ecosystem)
	switch ecoStr {
	case ecosystemNpm:
		return &NpmVersionRange{versionRange: vr}
	case ecosystemRubygems:
		return &RubyGemsVersionRange{versionRange: vr}
	case ecosystemPyPI, "pip": // "pip" is trivy-db's resolved ecosystem.Type for PyPI
		return &PyPIVersionRange{versionRange: vr}
	case ecosystemMaven:
		return &MavenVersionRange{versionRange: vr}
	case ecosystemGo:
		return &GoVersionRange{versionRange: vr}
	case ecosystemCrates, "cargo", ecosystemNuGet, ecosystemJulia: // "cargo" is trivy-db's resolved ecosystem.Type for crates.io
		return &SemVerRange{versionRange: vr}
	case ecosystemPackagist:
		return &DefaultVersionRange{versionRange: vr}
	default:
		return &DefaultVersionRange{versionRange: vr}
	}
}

// versionRange represents a range of versions
type versionRange struct {
	from       string
	to         string
	toIncluded bool
}

// constraint returns the range as a constraint string in the expected
// format for semver.NewConstraint
func (r *versionRange) String() string {
	// e.g. {"introduced": "1.2.0"}, {"last_affected": "1.2.0"}
	if r.toIncluded && r.from == r.to {
		return fmt.Sprintf("=%s", r.from)
	}

	var ver string
	if r.to != "" {
		ver = fmt.Sprintf("<%s", r.to)
		if r.toIncluded {
			ver = fmt.Sprintf("<=%s", r.to)
		}
	}

	if ver == "" {
		return fmt.Sprintf(">=%s", r.from)
	}

	// ">=0" can be omitted.
	// e.g. {"introduced": "0", "fixed": "1.2.3"} => "<1.2.3"
	if r.from == "0" {
		return ver
	}

	return fmt.Sprintf(">=%s, %s", r.from, ver)
}

func (r *versionRange) SetFixed(fixed string) {
	r.to = fixed
	r.toIncluded = false
}

func (r *versionRange) SetLastAffected(lastAffected string) {
	r.to = lastAffected
	r.toIncluded = true
}

type DefaultVersionRange struct {
	*versionRange
}

func (r *DefaultVersionRange) Contains(ver string) (bool, error) {
	eb := oops.With("version_range", r.String()).With("version", ver)

	c, err := version.NewConstraints(r.String())
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version constraint")
	}

	v, err := version.Parse(ver)
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version")
	}

	return c.Check(v), nil
}

type SemVerRange struct {
	*versionRange
}

func (r *SemVerRange) Contains(ver string) (bool, error) {
	eb := oops.Tags("semver").With("version_range", r.String()).With("version", ver)

	c, err := semver.NewConstraints(r.String())
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version constraint")
	}

	v, err := semver.Parse(ver)
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version")
	}

	return c.Check(v), nil
}

// lowestSemVer is the lowest version by SemVer precedence.
const lowestSemVer = "0.0.0-0"

// GoVersionRange represents a version range for Go modules.
//
// OSV defines {"introduced": "0"} as a version that sorts before any other version.
// However, ">=0" excludes v0.0.0-* pseudo-versions, since a pre-release sorts before its release.
// ">=0.0.0-0" covers every Go version, including pseudo-versions.
type GoVersionRange struct {
	*versionRange
}

// String returns ">=0.0.0-0" for an open-ended range from "0" (e.g. {"introduced": "0"} without an upper bound).
// Other ranges are formatted as in versionRange.String().
func (r *GoVersionRange) String() string {
	if r.from == "0" && r.to == "" {
		return ">=" + lowestSemVer
	}
	return r.versionRange.String()
}

// Contains uses the same comparison as Trivy uses for Go modules.
// Unlike semver.Constraints, it matches pre-releases (e.g. pseudo-versions) against ranges without a pre-release.
func (r *GoVersionRange) Contains(ver string) (bool, error) {
	eb := oops.Tags("go").With("version_range", r.String()).With("version", ver)

	c, err := version.NewConstraints(r.String())
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version constraint")
	}

	v, err := version.Parse(ver)
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version")
	}

	return c.Check(v), nil
}

type NpmVersionRange struct {
	*versionRange
}

func (r *NpmVersionRange) Contains(ver string) (bool, error) {
	eb := oops.Tags("npm").With("version_range", r.String()).With("version", ver)

	c, err := npm.NewConstraints(r.String())
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version constraint")
	}

	v, err := npm.NewVersion(ver)
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version")
	}

	return c.Check(v), nil
}

type RubyGemsVersionRange struct {
	*versionRange
}

func (r *RubyGemsVersionRange) Contains(ver string) (bool, error) {
	eb := oops.Tags("rubygems").With("version_range", r.String()).With("version", ver)

	c, err := gem.NewConstraints(r.String())
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version constraint")
	}

	v, err := gem.NewVersion(ver)
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version")
	}

	return c.Check(v), nil
}

type PyPIVersionRange struct {
	*versionRange
}

func (r *PyPIVersionRange) Contains(ver string) (bool, error) {
	eb := oops.Tags("pypi").With("version_range", r.String()).With("version", ver)

	c, err := pep440.NewSpecifiers(r.String())
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version constraint")
	}

	v, err := pep440.Parse(ver)
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version")
	}

	return c.Check(v), nil
}

type MavenVersionRange struct {
	*versionRange
}

func (r *MavenVersionRange) Contains(ver string) (bool, error) {
	eb := oops.Tags("maven").With("version_range", r.String()).With("version", ver)

	c, err := mvn.NewConstraints(r.String())
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version constraint")
	}

	v, err := mvn.NewVersion(ver)
	if err != nil {
		return false, eb.Wrapf(err, "failed to parse version")
	}

	return c.Check(v), nil
}
