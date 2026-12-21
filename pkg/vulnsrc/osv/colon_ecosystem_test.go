package osv

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/ecosystem"
	"github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/bucket"
)

// TestParseAffectedResolvedEcosystem verifies that version ranges are built
// from the bucket's resolved ecosystem rather than the raw OSV ecosystem string
// (e.g. "Seal:Go", "Echo:Go", "Seal:Maven", "PyPI:3.11").
func TestParseAffectedResolvedEcosystem(t *testing.T) {
	tests := []struct {
		name      string
		ecosystem string
		pkg       string
		ranges    []Range
		versions  []string
		wantVuln  []string
	}{
		{
			name:      "Seal:Go open range covers Go pseudo-versions",
			ecosystem: "Seal:Go",
			pkg:       "example.com/mod",
			ranges:    []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}}}},
			wantVuln:  []string{">=0.0.0-0"},
		},
		{
			name:      "Echo:Go open range covers Go pseudo-versions",
			ecosystem: "Echo:Go",
			pkg:       "example.com/mod",
			ranges:    []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}}}},
			wantVuln:  []string{">=0.0.0-0"},
		},
		{
			name:      "Go open range covers Go pseudo-versions",
			ecosystem: "Go",
			pkg:       "example.com/mod",
			ranges:    []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}}}},
			wantVuln:  []string{">=0.0.0-0"},
		},
		{
			name:      "Seal:Maven uses Maven version ordering when deduplicating versions",
			ecosystem: "Seal:Maven",
			pkg:       "org.example:demo",
			ranges:    []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}}},
			versions:  []string{"1.0.0-sp1"},
			wantVuln:  []string{"<1.0.0", "=1.0.0-sp1"},
		},
		{
			name:      "Seal:PyPI uses PyPI version semantics",
			ecosystem: "Seal:PyPI",
			pkg:       "qutebrowser",
			ranges:    []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "1.4.1"}}}},
			wantVuln:  []string{"<1.4.1"},
		},
		{
			name:      "PyPI with version suffix uses PyPI version semantics",
			ecosystem: "PyPI:3.11",
			pkg:       "qutebrowser",
			ranges:    []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "1.4.1"}}}},
			wantVuln:  []string{"<1.4.1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dataSources := map[ecosystem.Type]types.DataSource{
				ecosystem.Go:    {ID: "go", Name: "Go"},
				ecosystem.Maven: {ID: "maven", Name: "Maven"},
				ecosystem.Pip:   {ID: "pip", Name: "PyPI"},
			}
			resolveVendor := func(suffix string) (bucket.Bucket, error) {
				switch suffix {
				case "go":
					return bucket.NewGo(dataSources[ecosystem.Go])
				case "maven":
					return bucket.NewMaven(dataSources[ecosystem.Maven])
				case "pypi":
					return bucket.NewPyPI(dataSources[ecosystem.Pip])
				default:
					return nil, fmt.Errorf("unsupported suffix: %s", suffix)
				}
			}
			o := New("", types.SourceID("test"), dataSources,
				WithBucketResolver("seal", resolveVendor),
				WithBucketResolver("echo", resolveVendor),
			)
			entry := Entry{
				ID: "CVE-2026-0001",
				Affected: []Affected{{
					Package:  Package{Ecosystem: tt.ecosystem, Name: tt.pkg},
					Ranges:   tt.ranges,
					Versions: tt.versions,
				}},
			}
			advs, err := o.parseAffected(entry, []string{"CVE-2026-0001"}, nil, nil)
			require.NoError(t, err)
			require.Len(t, advs, 1)
			assert.Equal(t, tt.wantVuln, advs[0].VulnerableVersions)
		})
	}
}
