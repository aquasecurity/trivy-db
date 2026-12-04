package azurecsaf_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/utils"
	azurecsaf "github.com/aquasecurity/trivy-db/pkg/vulnsrc/azure-csaf"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrctest"
)

func TestMain(m *testing.M) {
	utils.Quiet = true
	os.Exit(m.Run())
}

const platform = "Azure Linux 4.0"

func TestVulnSrc_Update(t *testing.T) {
	dataSource := vulnsrctest.WantValues{
		Key: []string{"data-source", platform},
		Value: types.DataSource{
			ID:   vulnerability.AzureCSAFVEX,
			Name: "Azure Linux CSAF VEX",
			URL:  "https://msrc.microsoft.com/csaf/vex/",
		},
	}

	tests := []struct {
		name       string
		dir        string
		wantValues []vulnsrctest.WantValues
		noBuckets  [][]string
		noKeys     [][]string
		wantErr    string
	}{
		{
			name: "happy path",
			dir:  filepath.Join("testdata", "happy"),
			wantValues: []vulnsrctest.WantValues{
				dataSource,
				{
					// The fixed product 0:6.18.57-1.12.azl4 is lower than vendor_fix, and older builds are under_investigation.
					Key:   []string{"advisory-detail", "CVE-2026-99083", platform, "kernel"},
					Value: &types.Advisory{FixedVersion: "0:6.18.62-1.1.azl4"},
				},
				{
					Key:   []string{"vulnerability-id", "CVE-2026-99083"},
					Value: map[string]any{},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2026-99083", string(vulnerability.AzureCSAFVEX)},
					Value: types.VulnerabilityDetail{
						Severity:     types.SeverityHigh,
						CvssVectorV3: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
						CvssScoreV3:  8.8,
					},
				},
				{
					// vendor_fix has a doubled epoch, "0:1:30.2-17.azl4".
					Key:   []string{"advisory-detail", "CVE-2007-6109", platform, "emacs"},
					Value: &types.Advisory{FixedVersion: "1:30.2-17.azl4"},
				},
				{
					// vendor_fix has a doubled epoch and a doubled suffix, "0:1:4.8.7-84.azl4.azl4".
					Key:   []string{"advisory-detail", "CVE-2015-0295", platform, "qt"},
					Value: &types.Advisory{FixedVersion: "1:4.8.7-84.azl4"},
				},
				{
					// The fixed product without vendor_fix.
					Key:   []string{"advisory-detail", "CVE-2026-75806", platform, "edk2"},
					Value: &types.Advisory{FixedVersion: "0:20260812-5.azl4"},
				},
				{
					Key:   []string{"advisory-detail", "CVE-2026-75806", platform, "openssl"},
					Value: &types.Advisory{FixedVersion: "1:3.5.9-13.azl4"},
				},
				{
					// An exact known_affected build without a fix.
					Key:   []string{"advisory-detail", "CVE-2026-75806", platform, "rust"},
					Value: &types.Advisory{Status: types.StatusAffected},
				},
				{
					// Only under_investigation.
					Key:   []string{"advisory-detail", "CVE-2026-75806", platform, "linux-sgx"},
					Value: &types.Advisory{Status: types.StatusUnderInvestigation},
				},
				{
					// The score covers Azure Linux 3.0 and Azure Linux 4.0 products.
					Key: []string{"vulnerability-detail", "CVE-2026-75806", string(vulnerability.AzureCSAFVEX)},
					Value: types.VulnerabilityDetail{
						Severity:     types.SeverityMedium,
						CvssVectorV3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
						CvssScoreV3:  5.3,
					},
				},
				{
					Key:   []string{"advisory-detail", "CVE-2022-25634", platform, "qt"},
					Value: &types.Advisory{Status: types.StatusUnderInvestigation},
				},
				{
					// 0:6.18.57-1.6.azl4 is known_affected and the newer 0:6.18.57-1.7.azl4 is known_not_affected.
					Key:   []string{"advisory-detail", "CVE-2026-99271", platform, "kernel"},
					Value: &types.Advisory{Status: types.StatusAffected},
				},
				{
					Key:   []string{"advisory-detail", "CVE-2026-4176", platform, "nodejs22"},
					Value: &types.Advisory{Status: types.StatusAffected},
				},
				{
					// 0:26.2.5.21-14.azl4 is under_investigation and the newer 0:26.2.5.21-18.azl4 is known_not_affected.
					Key:   []string{"advisory-detail", "CVE-2026-4176", platform, "erlang"},
					Value: &types.Advisory{Status: types.StatusUnderInvestigation},
				},
				{
					// 2025/msrc_cve-2013-1633.json is newer than 2013/msrc_cve-2013-1633.json, which has a fix.
					Key:   []string{"advisory-detail", "CVE-2013-1633", platform, "python-pip"},
					Value: &types.Advisory{Status: types.StatusUnderInvestigation},
				},
			},
			noBuckets: [][]string{
				// Azure Linux 3.0 and CBL-Mariner products with fixes in the same document.
				{"advisory-detail", "CVE-2007-6109", "Azure Linux 3.0"},
				{"advisory-detail", "CVE-2007-6109", "CBL-Mariner 2.0"},
				{"advisory-detail", "CVE-2026-99083", "Azure Linux 3.0"},
				// The score covers only a CBL-Mariner product.
				{"vulnerability-detail", "CVE-2022-25634"},
				// No scores.
				{"vulnerability-detail", "CVE-2026-99271"},
			},
			noKeys: [][]string{
				// Only known_not_affected.
				{"advisory-detail", "CVE-2026-4176", platform, "cmake"},
				// Only in the older document of the CVE.
				{"advisory-detail", "CVE-2013-1633", platform, "python-setuptools"},
			},
		},
		{
			name: "broken documents and products are skipped",
			dir:  filepath.Join("testdata", "broken"),
			wantValues: []vulnsrctest.WantValues{
				dataSource,
				{
					// vendor_fix has no version, so the fixed product is used.
					// The product with an invalid name was under_investigation and changes nothing.
					Key:   []string{"advisory-detail", "CVE-2026-99083", platform, "kernel"},
					Value: &types.Advisory{FixedVersion: "0:6.18.57-1.12.azl4"},
				},
			},
			noBuckets: [][]string{
				// No product_tree.
				{"advisory-detail", "CVE-2013-1633"},
				// The CVE ID does not pass CSAF validation.
				{"advisory-detail", "CVE-2026-99271"},
			},
		},
		{
			name:    "no such directory",
			dir:     filepath.Join("testdata", "nosuch"),
			wantErr: "no such file or directory",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vs := azurecsaf.NewVulnSrc()
			vulnsrctest.TestUpdate(t, vs, vulnsrctest.TestUpdateArgs{
				Dir:        tt.dir,
				WantValues: tt.wantValues,
				WantErr:    tt.wantErr,
				NoBuckets:  tt.noBuckets,
				NoKeys:     tt.noKeys,
			})
		})
	}
}
