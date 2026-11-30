package osv_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/osv"
)

func TestSemVerRangeIntroducedZeroContainsPreReleases(t *testing.T) {
	for _, ecosystem := range []string{"Go"} {
		t.Run(ecosystem, func(t *testing.T) {
			r := osv.NewVersionRange(ecosystem, "0")
			assert.Equal(t, ">=0.0.0-0", r.String())

			for _, version := range []string{
				"0.0.0-20261009182249-c623b6c37b79",
				"0.1.0-deprecated",
				"1.0.0",
			} {
				contains, err := r.Contains(version)
				require.NoError(t, err)
				assert.True(t, contains, version)
			}
		})
	}
}
