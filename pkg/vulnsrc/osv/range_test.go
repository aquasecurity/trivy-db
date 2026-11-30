package osv_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/osv"
)

func TestNewVersionRange(t *testing.T) {
	tests := []struct {
		name         string
		ecosystem    string
		from         string
		fixed        string
		lastAffected string
		wantString   string
		versions     map[string]bool
	}{
		{
			name:       "open-ended range from zero",
			ecosystem:  "Go",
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
			ecosystem:  "Go",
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
			ecosystem:    "Go",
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
			ecosystem:  "Go",
			from:       "1.2.0",
			wantString: ">=1.2.0",
			versions: map[string]bool{
				"1.1.9": false,
				"1.2.0": true,
			},
		},
		{
			name:       "crates.io keeps the open-ended range from zero",
			ecosystem:  "crates.io",
			from:       "0",
			wantString: ">=0",
			versions: map[string]bool{
				"1.0.0": true,
			},
		},
		{
			name:       "NuGet keeps the open-ended range from zero",
			ecosystem:  "NuGet",
			from:       "0",
			wantString: ">=0",
			versions: map[string]bool{
				"1.0.0": true,
			},
		},
		{
			name:       "Julia keeps the open-ended range from zero",
			ecosystem:  "Julia",
			from:       "0",
			wantString: ">=0",
			versions: map[string]bool{
				"1.0.0": true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := osv.NewVersionRange(tt.ecosystem, tt.from)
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
