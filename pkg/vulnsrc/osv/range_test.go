package osv_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/osv"
)

func TestGoVersionRange(t *testing.T) {
	tests := []struct {
		name         string
		from         string
		fixed        string
		lastAffected string
		wantString   string
		versions     map[string]bool
	}{
		{
			name:       "open-ended range from zero",
			from:       "0",
			wantString: ">=0.0.0-0",
			versions: map[string]bool{
				"0.0.0-20261009182249-c623b6c37b79": true,
				"0.1.0-deprecated":                  true,
				"1.0.0":                             true,
			},
		},
		{
			name:       "range from zero with fixed version",
			from:       "0",
			fixed:      "4.0.2",
			wantString: "<4.0.2",
			versions: map[string]bool{
				"0.0.0-20250101000000-abcdefabcdef": true,
				"4.0.2":                             false,
			},
		},
		{
			name:         "range from zero with last affected version",
			from:         "0",
			lastAffected: "1.2.5",
			wantString:   "<=1.2.5",
			versions: map[string]bool{
				"0.0.0-20250101000000-abcdefabcdef": true,
				"1.2.5":                             true,
				"1.2.6":                             false,
			},
		},
		{
			name:       "open-ended range from non-zero version",
			from:       "1.2.0",
			wantString: ">=1.2.0",
			versions: map[string]bool{
				"1.1.9": false,
				"1.2.0": true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := osv.NewVersionRange("Go", tt.from)
			if tt.fixed != "" {
				r.SetFixed(tt.fixed)
			}
			if tt.lastAffected != "" {
				r.SetLastAffected(tt.lastAffected)
			}

			assert.Equal(t, tt.wantString, r.String())
			for version, want := range tt.versions {
				got, err := r.Contains(version)
				require.NoError(t, err)
				assert.Equal(t, want, got, version)
			}
		})
	}
}

func TestSemVerRangeIntroducedZeroRemainsUnchangedOutsideGo(t *testing.T) {
	for _, ecosystem := range []string{"crates.io", "NuGet", "Julia"} {
		t.Run(ecosystem, func(t *testing.T) {
			r := osv.NewVersionRange(ecosystem, "0")
			assert.Equal(t, ">=0", r.String())
		})
	}
}
