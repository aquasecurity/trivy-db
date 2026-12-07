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
		introduced   string
		fixed        string
		lastAffected string
		version      string
		wantString   string
		wantContains bool
	}{
		{
			name:         "open-ended range from 0 covers pseudo-versions",
			ecosystem:    "Go",
			introduced:   "0",
			version:      "0.0.0-20261009182249-c623b6c37b79",
			wantString:   ">=0.0.0-0",
			wantContains: true,
		},
		{
			name:         "open-ended range from 0 covers releases",
			ecosystem:    "Go",
			introduced:   "0",
			version:      "1.2.3",
			wantString:   ">=0.0.0-0",
			wantContains: true,
		},
		{
			name:         "range from 0 with fixed version covers pseudo-versions below it",
			ecosystem:    "Go",
			introduced:   "0",
			fixed:        "4.0.2",
			version:      "0.0.0-20250101000000-abcdefabcdef",
			wantString:   "<4.0.2",
			wantContains: true,
		},
		{
			name:         "range from 0 with fixed version excludes the fixed version",
			ecosystem:    "Go",
			introduced:   "0",
			fixed:        "4.0.2",
			version:      "4.0.2",
			wantString:   "<4.0.2",
			wantContains: false,
		},
		{
			name:         "range from 0 with last affected version covers pseudo-versions",
			ecosystem:    "Go",
			introduced:   "0",
			lastAffected: "1.2.5",
			version:      "0.0.0-20240101000000-abcdef123456",
			wantString:   "<=1.2.5",
			wantContains: true,
		},
		{
			name:         "range from 0 with last affected version excludes later versions",
			ecosystem:    "Go",
			introduced:   "0",
			lastAffected: "1.2.5",
			version:      "1.2.6",
			wantString:   "<=1.2.5",
			wantContains: false,
		},
		{
			name:         "open-ended range from non-zero version",
			ecosystem:    "Go",
			introduced:   "1.2.0",
			version:      "1.1.0",
			wantString:   ">=1.2.0",
			wantContains: false,
		},
		{
			name:         "range with last affected version",
			ecosystem:    "Go",
			introduced:   "1.2.0",
			lastAffected: "1.2.5",
			version:      "1.2.5",
			wantString:   ">=1.2.0, <=1.2.5",
			wantContains: true,
		},
		{
			name:         "crates.io keeps the open-ended range from 0",
			ecosystem:    "crates.io",
			introduced:   "0",
			version:      "1.2.3",
			wantString:   ">=0",
			wantContains: true,
		},
		{
			name:         "NuGet keeps the open-ended range from 0",
			ecosystem:    "NuGet",
			introduced:   "0",
			version:      "1.2.3",
			wantString:   ">=0",
			wantContains: true,
		},
		{
			name:         "Julia keeps the open-ended range from 0",
			ecosystem:    "Julia",
			introduced:   "0",
			version:      "1.2.3",
			wantString:   ">=0",
			wantContains: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := osv.NewVersionRange(tt.ecosystem, tt.introduced)
			if tt.fixed != "" {
				r.SetFixed(tt.fixed)
			}
			if tt.lastAffected != "" {
				r.SetLastAffected(tt.lastAffected)
			}
			assert.Equal(t, tt.wantString, r.String())

			got, err := r.Contains(tt.version)
			require.NoError(t, err)
			assert.Equal(t, tt.wantContains, got)
		})
	}
}
