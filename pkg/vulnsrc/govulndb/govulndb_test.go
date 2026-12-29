package govulndb_test

import (
	"path/filepath"
	"testing"

	"github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/utils"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/govulndb"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrctest"
)

func TestVulnSrc_Update(t *testing.T) {
	tests := []struct {
		name       string
		dir        string
		wantValues []vulnsrctest.WantValues
		noBuckets  [][]string
		wantErr    string
	}{
		{
			name: "happy path",
			dir:  filepath.Join("testdata", "happy"),
			wantValues: []vulnsrctest.WantValues{
				{
					Key: []string{
						"data-source",
						"go::The Go Vulnerability Database",
					},
					Value: types.DataSource{
						ID:   vulnerability.GoVulnDB,
						Name: "The Go Vulnerability Database",
						URL:  "https://pkg.go.dev/vuln/",
					},
				},
				{
					Key: []string{
						"advisory-detail",
						"CVE-2023-45288",
						"go::The Go Vulnerability Database",
						"stdlib",
					},
					Value: types.Advisory{
						VendorIDs: []string{
							"GHSA-4v7x-pqxf-cx7m",
							"GO-2024-2687",
						},
						PatchedVersions: []string{
							"1.21.9",
							"1.22.2",
						},
						VulnerableVersions: []string{
							"<1.21.9",
							">=1.22.0-0, <1.22.2",
						},
						OSes: []string{
							"windows",
						},
						Arches: []string{
							"amd64",
							"ppc64le",
						},
					},
				},
				{
					Key: []string{
						"vulnerability-detail",
						"CVE-2023-45288",
						"govulndb",
					},
					Value: types.VulnerabilityDetail{
						Title:       "HTTP/2 CONTINUATION flood in net/http",
						Description: "An attacker may cause an HTTP/2 endpoint to read arbitrary amounts of header data by sending an excessive number of CONTINUATION frames.\n\nMaintaining HPACK state requires parsing and processing all HEADERS and CONTINUATION frames on a connection. When a request's headers exceed MaxHeaderBytes, no memory is allocated to store the excess headers, but they are still parsed.\n\nThis permits an attacker to cause an HTTP/2 endpoint to read arbitrary amounts of header data, all associated with a request which is going to be rejected. These headers can include Huffman-encoded data which is significantly more expensive for the receiver to decode than for an attacker to send.\n\nThe fix sets a limit on the amount of excess header frames we will process before closing a connection.",
						References: []string{
							"https://go.dev/issue/65051",
							"https://go.dev/cl/576155",
							"https://groups.google.com/g/golang-announce/c/YgW0sx8mN3M",
							"https://pkg.go.dev/vuln/GO-2024-2687",
						},
					},
				},
				{
					Key: []string{
						"vulnerability-id",
						"CVE-2023-45288",
					},
					Value: map[string]any{},
				},
				// golang.org/x/* modules are also sourced from go-vulndb
				{
					Key: []string{
						"advisory-detail",
						"CVE-2025-22869",
						"go::The Go Vulnerability Database",
						"golang.org/x/crypto",
					},
					Value: types.Advisory{
						VendorIDs: []string{
							"GO-2025-3487",
						},
						PatchedVersions: []string{
							"0.35.0",
						},
						VulnerableVersions: []string{
							"<0.35.0",
						},
					},
				},
				{
					Key: []string{
						"vulnerability-detail",
						"CVE-2025-22869",
						"govulndb",
					},
					Value: types.VulnerabilityDetail{
						Title:       "Potential denial of service in golang.org/x/crypto",
						Description: "SSH servers which implement file transfer protocols are vulnerable to a denial of service attack from clients which complete the key exchange slowly, or not at all, causing pending content to be read into memory, but never transmitted.",
						References: []string{
							"https://go.dev/cl/652135",
							"https://pkg.go.dev/vuln/GO-2025-3487",
						},
					},
				},
				{
					Key: []string{
						"vulnerability-id",
						"CVE-2025-22869",
					},
					Value: map[string]any{},
				},
				// {"introduced": "0"} with a fixed version omits the lower bound.
				{
					Key: []string{
						"advisory-detail",
						"GO-2026-5932",
						"go::The Go Vulnerability Database",
						"golang.org/x/crypto",
					},
					Value: types.Advisory{
						PatchedVersions: []string{
							"0.58.1-0.20261009181718-2f1f834330b2",
						},
						VulnerableVersions: []string{
							"<0.58.1-0.20261009181718-2f1f834330b2",
						},
					},
				},
				// {"introduced": "0"} without an upper bound must cover v0.0.0-* pseudo-versions.
				{
					Key: []string{
						"advisory-detail",
						"GO-2026-5932",
						"go::The Go Vulnerability Database",
						"golang.org/x/crypto/openpgp",
					},
					Value: types.Advisory{
						VulnerableVersions: []string{
							">=0.0.0-0",
						},
					},
				},
				// An entry with several CVE-IDs saves an advisory for each CVE-ID.
				// golang.org/x/net is repeated in the entry, so its ranges are merged.
				{
					Key: []string{
						"advisory-detail",
						"CVE-2019-9512",
						"go::The Go Vulnerability Database",
						"stdlib",
					},
					Value: types.Advisory{
						VendorIDs: []string{
							"GHSA-39qc-96h7-956f",
							"GHSA-hgr8-6h9x-f7q9",
							"GO-2022-0536",
						},
						PatchedVersions: []string{
							"1.11.13",
							"1.12.8",
						},
						VulnerableVersions: []string{
							"<1.11.13",
							">=1.12.0-0, <1.12.8",
						},
					},
				},
				{
					Key: []string{
						"advisory-detail",
						"CVE-2019-9512",
						"go::The Go Vulnerability Database",
						"golang.org/x/net",
					},
					Value: types.Advisory{
						VendorIDs: []string{
							"GHSA-39qc-96h7-956f",
							"GHSA-hgr8-6h9x-f7q9",
							"GO-2022-0536",
						},
						PatchedVersions: []string{
							"0.0.0-20190813141303-74dc4d7220e7",
							"0.1.1",
						},
						VulnerableVersions: []string{
							"<0.0.0-20190813141303-74dc4d7220e7",
							">=0.1.0, <0.1.1",
						},
					},
				},
				{
					Key: []string{
						"vulnerability-detail",
						"CVE-2019-9512",
						"govulndb",
					},
					Value: types.VulnerabilityDetail{
						Title:       "Reset flood in net/http and golang.org/x/net/http",
						Description: "Some HTTP/2 implementations are vulnerable to a reset flood, potentially leading to a denial of service.",
						References: []string{
							"https://go.dev/cl/190137",
							"https://go.dev/issue/33606",
							"https://pkg.go.dev/vuln/GO-2022-0536",
						},
						LastModifiedDate: utils.MustTimeParse("2024-05-20T16:03:47Z"),
						PublishedDate:    utils.MustTimeParse("2022-08-01T22:20:53Z"),
					},
				},
				{
					Key: []string{
						"vulnerability-id",
						"CVE-2019-9512",
					},
					Value: map[string]any{},
				},
				{
					Key: []string{
						"advisory-detail",
						"CVE-2019-9514",
						"go::The Go Vulnerability Database",
						"stdlib",
					},
					Value: types.Advisory{
						VendorIDs: []string{
							"GHSA-39qc-96h7-956f",
							"GHSA-hgr8-6h9x-f7q9",
							"GO-2022-0536",
						},
						PatchedVersions: []string{
							"1.11.13",
							"1.12.8",
						},
						VulnerableVersions: []string{
							"<1.11.13",
							">=1.12.0-0, <1.12.8",
						},
					},
				},
				{
					Key: []string{
						"advisory-detail",
						"CVE-2019-9514",
						"go::The Go Vulnerability Database",
						"golang.org/x/net",
					},
					Value: types.Advisory{
						VendorIDs: []string{
							"GHSA-39qc-96h7-956f",
							"GHSA-hgr8-6h9x-f7q9",
							"GO-2022-0536",
						},
						PatchedVersions: []string{
							"0.0.0-20190813141303-74dc4d7220e7",
							"0.1.1",
						},
						VulnerableVersions: []string{
							"<0.0.0-20190813141303-74dc4d7220e7",
							">=0.1.0, <0.1.1",
						},
					},
				},
				{
					Key: []string{
						"vulnerability-detail",
						"CVE-2019-9514",
						"govulndb",
					},
					Value: types.VulnerabilityDetail{
						Title:       "Reset flood in net/http and golang.org/x/net/http",
						Description: "Some HTTP/2 implementations are vulnerable to a reset flood, potentially leading to a denial of service.",
						References: []string{
							"https://go.dev/cl/190137",
							"https://go.dev/issue/33606",
							"https://pkg.go.dev/vuln/GO-2022-0536",
						},
						LastModifiedDate: utils.MustTimeParse("2024-05-20T16:03:47Z"),
						PublishedDate:    utils.MustTimeParse("2022-08-01T22:20:53Z"),
					},
				},
				{
					Key: []string{
						"vulnerability-id",
						"CVE-2019-9514",
					},
					Value: map[string]any{},
				},
			},
			noBuckets: [][]string{
				// The CVE-IDs are saved instead of the Go vulnerability ID
				{
					"advisory-detail",
					"GO-2022-0536",
				},
				{
					"vulnerability-id",
					"GO-2022-0536",
				},
				// We should not save third-party modules other than golang.org/x/*
				{
					"advisory-detail",
					"CVE-2021-41803",
				},
				{
					"vulnerability-detail",
					"CVE-2021-41803",
				},
				{
					"vulnerability-id",
					"CVE-2021-41803",
				},
			},
		},
		{
			name:    "sad path (dir doesn't exist)",
			dir:     filepath.Join("testdata", "badPath"),
			wantErr: "no such file or directory",
		},
		{
			name:    "sad path (failed to decode)",
			dir:     filepath.Join("testdata", "sad"),
			wantErr: "json decode error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vs := govulndb.NewVulnSrc()
			vulnsrctest.TestUpdate(t, vs, vulnsrctest.TestUpdateArgs{
				Dir:        tt.dir,
				WantValues: tt.wantValues,
				WantErr:    tt.wantErr,
				NoBuckets:  tt.noBuckets,
			})
		})
	}
}
