package alma_test

import (
	"path/filepath"
	"testing"

	"github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/alma"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrctest"
)

func TestVulnSrc_Update(t *testing.T) {
	tests := []struct {
		name       string
		dir        string
		wantValues []vulnsrctest.WantValues
		wantErr    string
	}{
		{
			name: "happy path",
			dir:  filepath.Join("testdata", "happy"),
			wantValues: []vulnsrctest.WantValues{
				{
					Key: []string{"data-source", "alma 8"},
					Value: types.DataSource{
						ID:   vulnerability.Alma,
						Name: "AlmaLinux Product Errata",
						URL:  "https://errata.almalinux.org/",
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2021-27918", "alma 8", "go-toolset:rhel8::go-toolset"},
					Value: types.Advisories{
						FixedVersion: "1.15.14-1.module_el8.4.0+2519+614b07b8",
						Entries: []types.Advisory{
							{
								FixedVersion: "1.15.14-1.module_el8.4.0+2519+614b07b8",
								Arches:       []string{"x86_64"},
								VendorIDs:    []string{"ALSA-2021:3076"},
							},
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2021-27918", "alma 8", "go-toolset:rhel8::golang"},
					Value: types.Advisories{
						FixedVersion: "1.15.14-1.module_el8.4.0+2519+614b07b8",
						Entries: []types.Advisory{
							{
								FixedVersion: "1.15.14-1.module_el8.4.0+2519+614b07b8",
								Arches:       []string{"x86_64"},
								VendorIDs:    []string{"ALSA-2021:3076"},
							},
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2021-31525", "alma 8", "go-toolset:rhel8::go-toolset"},
					Value: types.Advisories{
						FixedVersion: "1.15.14-1.module_el8.4.0+2519+614b07b8",
						Entries: []types.Advisory{
							{
								FixedVersion: "1.15.14-1.module_el8.4.0+2519+614b07b8",
								Arches:       []string{"x86_64"},
								VendorIDs:    []string{"ALSA-2021:3076"},
							},
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2021-31525", "alma 8", "go-toolset:rhel8::golang"},
					Value: types.Advisories{
						FixedVersion: "1.15.14-1.module_el8.4.0+2519+614b07b8",
						Entries: []types.Advisory{
							{
								FixedVersion: "1.15.14-1.module_el8.4.0+2519+614b07b8",
								Arches:       []string{"x86_64"},
								VendorIDs:    []string{"ALSA-2021:3076"},
							},
						},
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2021-27918", "alma"},
					Value: types.VulnerabilityDetail{
						Severity:    types.SeverityMedium,
						Title:       "Moderate: go-toolset:rhel8 security, bug fix, and enhancement update",
						Description: "Go Toolset provides the Go programming language tools and libraries. Go is alternatively known as golang. \n\nThe following packages have been upgraded to a later upstream version: golang (1.15.14). (BZ#1982287)\n\nSecurity Fix(es):\n\n* golang: encoding/xml: infinite loop when using xml.NewTokenDecoder with a custom TokenReader (CVE-2021-27918)\n\n* golang: net/http: panic in ReadRequest and ReadResponse when reading a very large header (CVE-2021-31525)\n\n* golang: archive/zip: malformed archive may cause panic or memory exhaustion (CVE-2021-33196)\n\n* golang: crypto/tls: certificate of wrong type is causing TLS client to panic (CVE-2021-34558)\n\nFor more details about the security issue(s), including the impact, a CVSS score, acknowledgments, and other related information, refer to the CVE page(s) listed in the References section.\n\nBug Fix(es):\n\n* FIPS mode AES CBC CryptBlocks incorrectly re-initializes IV in file crypto/internal/boring/aes.go (BZ#1978567)\n\n* FIPS mode AES CBC Decrypter produces incorrect result (BZ#1983976)",
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2021-31525", "alma"},
					Value: types.VulnerabilityDetail{
						Severity:    types.SeverityMedium,
						Title:       "Moderate: go-toolset:rhel8 security, bug fix, and enhancement update",
						Description: "Go Toolset provides the Go programming language tools and libraries. Go is alternatively known as golang. \n\nThe following packages have been upgraded to a later upstream version: golang (1.15.14). (BZ#1982287)\n\nSecurity Fix(es):\n\n* golang: encoding/xml: infinite loop when using xml.NewTokenDecoder with a custom TokenReader (CVE-2021-27918)\n\n* golang: net/http: panic in ReadRequest and ReadResponse when reading a very large header (CVE-2021-31525)\n\n* golang: archive/zip: malformed archive may cause panic or memory exhaustion (CVE-2021-33196)\n\n* golang: crypto/tls: certificate of wrong type is causing TLS client to panic (CVE-2021-34558)\n\nFor more details about the security issue(s), including the impact, a CVSS score, acknowledgments, and other related information, refer to the CVE page(s) listed in the References section.\n\nBug Fix(es):\n\n* FIPS mode AES CBC CryptBlocks incorrectly re-initializes IV in file crypto/internal/boring/aes.go (BZ#1978567)\n\n* FIPS mode AES CBC Decrypter produces incorrect result (BZ#1983976)",
					},
				},
				{
					Key:   []string{"vulnerability-id", "CVE-2021-27918"},
					Value: map[string]any{},
				},
				{
					Key:   []string{"vulnerability-id", "CVE-2021-31525"},
					Value: map[string]any{},
				},
			},
		},
		{
			name: "duplicate advisories",
			dir:  filepath.Join("testdata", "duplicate"),
			wantValues: []vulnsrctest.WantValues{
				{
					Key: []string{"advisory-detail", "CVE-2020-7754", "alma 8", "nodejs:14::nodejs-nodemon"},
					Value: types.Advisories{
						FixedVersion: "2.0.3-1.module_el8.3.0+2022+0cf59502",
						Entries: []types.Advisory{
							{
								FixedVersion: "2.0.3-1.module_el8.3.0+2022+0cf59502",
								Arches:       []string{"noarch"},
								VendorIDs:    []string{"ALSA-2021:0551"},
							},
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2020-7754", "alma 8", "nodejs:14::nodejs-packaging"},
					Value: types.Advisories{
						FixedVersion: "23-3.module_el8.3.0+2022+0cf59502",
						Entries: []types.Advisory{
							{
								FixedVersion: "23-3.module_el8.3.0+2022+0cf59502",
								Arches:       []string{"noarch"},
								VendorIDs:    []string{"ALSA-2021:0551"},
							},
						},
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2020-7754", "alma"},
					Value: types.VulnerabilityDetail{
						Severity:    types.SeverityHigh,
						Title:       "Important: nodejs:14 security and bug fix update",
						Description: "Node.js is a software development platform for building fast and scalable network applications in the JavaScript programming language. \n\nThe following packages have been upgraded to a later upstream version: nodejs (14.15.4).\n\nSecurity Fix(es):\n\n* nodejs-npm-user-validate: improper input validation when validating user emails leads to ReDoS (CVE-2020-7754)\n\n* nodejs-y18n: prototype pollution vulnerability (CVE-2020-7774)\n\n* nodejs-ini: prototype pollution via malicious INI file (CVE-2020-7788)\n\n* nodejs: use-after-free in the TLS implementation (CVE-2020-8265)\n\n* c-ares: ares_parse_{a,aaaa}_reply() insufficient naddrttls validation DoS (CVE-2020-8277)\n\n* nodejs-ajv: prototype pollution via crafted JSON schema in ajv.validate function (CVE-2020-15366)\n\n* nodejs: HTTP request smuggling via two copies of a header field in an http request (CVE-2020-8287)\n\nFor more details about the security issue(s), including the impact, a CVSS score, acknowledgments, and other related information, refer to the CVE page(s) listed in the References section.\n\nBug Fix(es):\n\n* yarn install crashes with nodejs:14 on aarch64 (BZ#1916465)",
					},
				},
				{
					Key:   []string{"vulnerability-id", "CVE-2020-7754"},
					Value: map[string]any{},
				},
			},
		},
		{
			name: "multi-arch advisories",
			dir:  filepath.Join("testdata", "multiarch"),
			wantValues: []vulnsrctest.WantValues{
				{
					Key: []string{"data-source", "alma 9"},
					Value: types.DataSource{
						ID:   vulnerability.Alma,
						Name: "AlmaLinux Product Errata",
						URL:  "https://errata.almalinux.org/",
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2025-0624", "alma 9", "grub2-common"},
					Value: types.Advisories{
						FixedVersion: "1:2.06-94.el9_5.alma.1",
						Entries: []types.Advisory{
							{
								FixedVersion: "1:2.06-94.el9_5.alma.1",
								Arches:       []string{"noarch"},
								VendorIDs:    []string{"ALSA-2025:2867"},
							},
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2025-0624", "alma 9", "grub2-efi-x64"},
					Value: types.Advisories{
						FixedVersion: "1:2.06-94.el9_5.alma.1",
						Entries: []types.Advisory{
							{
								FixedVersion: "1:2.06-94.el9_5.alma.1",
								Arches:       []string{"x86_64"},
								VendorIDs:    []string{"ALSA-2025:2867"},
							},
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2025-0624", "alma 9", "grub2-efi-aa64"},
					Value: types.Advisories{
						FixedVersion: "0.0.0",
						Entries: []types.Advisory{
							{
								FixedVersion: "1:2.06-94.el9_5.alma.1",
								Arches:       []string{"aarch64"},
								VendorIDs:    []string{"ALSA-2025:2867"},
							},
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2025-0624", "alma 9", "grub2-ppc64le"},
					Value: types.Advisories{
						FixedVersion: "0.0.0",
						Entries: []types.Advisory{
							{
								FixedVersion: "1:2.06-94.el9_5.alma.1",
								Arches:       []string{"ppc64le"},
								VendorIDs:    []string{"ALSA-2025:2867"},
							},
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2025-0624", "alma 9", "grub2-tools"},
					Value: types.Advisories{
						FixedVersion: "1:2.06-94.el9_5.alma.1",
						Entries: []types.Advisory{
							{
								FixedVersion: "1:2.06-94.el9_5.alma.1",
								Arches:       []string{"x86_64"},
								VendorIDs:    []string{"ALSA-2025:2867"},
							},
							{
								FixedVersion: "1:2.06-94.el9_5.alma.2",
								Arches:       []string{"aarch64"},
								VendorIDs:    []string{"ALSA-2025:2867"},
							},
						},
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2025-0624", "alma"},
					Value: types.VulnerabilityDetail{
						Severity:    types.SeverityHigh,
						Title:       "Important: grub2 security update",
						Description: "Security Fix(es):\n\n* grub2: net: Out-of-bounds read in netbuff allocations (CVE-2025-0624)",
						References:  []string{"https://errata.almalinux.org/9/ALSA-2025-2867.html"},
					},
				},
				{
					Key:   []string{"vulnerability-id", "CVE-2025-0624"},
					Value: map[string]any{},
				},
			},
		},
		{
			name:    "sad path",
			dir:     filepath.Join("testdata", "sad"),
			wantErr: "json decode error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vs := alma.NewVulnSrc()
			vulnsrctest.TestUpdate(t, vs, vulnsrctest.TestUpdateArgs{
				Dir:        tt.dir,
				WantValues: tt.wantValues,
				WantErr:    tt.wantErr,
			})
		})
	}
}

func TestAlma_Get(t *testing.T) {
	type args struct {
		release string
		pkgName string
		arch    string
	}
	tests := []struct {
		name     string
		args     args
		fixtures []string
		want     []types.Advisory
		wantErr  string
	}{
		{
			name:     "the same fixed version",
			fixtures: []string{"testdata/fixtures/happy.yaml", "testdata/fixtures/data-source.yaml"},
			args: args{
				release: "9",
				pkgName: "bind",
				arch:    "x86_64",
			},
			want: []types.Advisory{
				{
					VulnerabilityID: "CVE-2022-0396",
					FixedVersion:    "32:9.16.23-0.9.el9",
					Arches: []string{
						"aarch64",
						"x86_64",
					},
					VendorIDs: []string{"ALSA-2022:7643"},
					DataSource: &types.DataSource{
						ID:   "alma",
						Name: "AlmaLinux Product Errata",
						URL:  "https://errata.almalinux.org/",
					},
				},
			},
		},
		{
			name:     "aarch64-only package",
			fixtures: []string{"testdata/fixtures/happy.yaml", "testdata/fixtures/data-source.yaml"},
			args: args{
				release: "9",
				pkgName: "grub2-efi-aa64",
				arch:    "aarch64",
			},
			want: []types.Advisory{
				{
					VulnerabilityID: "CVE-2025-0624",
					FixedVersion:    "1:2.06-94.el9_5.alma.1",
					Arches:          []string{"aarch64"},
					VendorIDs:       []string{"ALSA-2025:2867"},
					DataSource: &types.DataSource{
						ID:   "alma",
						Name: "AlmaLinux Product Errata",
						URL:  "https://errata.almalinux.org/",
					},
				},
			},
		},
		{
			name:     "aarch64-only package does not match x86_64",
			fixtures: []string{"testdata/fixtures/happy.yaml", "testdata/fixtures/data-source.yaml"},
			args: args{
				release: "9",
				pkgName: "grub2-efi-aa64",
				arch:    "x86_64",
			},
		},
		{
			name:     "different fixed versions for different arches",
			fixtures: []string{"testdata/fixtures/happy.yaml", "testdata/fixtures/data-source.yaml"},
			args: args{
				release: "9",
				pkgName: "grub2-tools",
				arch:    "aarch64",
			},
			want: []types.Advisory{
				{
					VulnerabilityID: "CVE-2025-0624",
					FixedVersion:    "1:2.06-94.el9_5.alma.2",
					Arches:          []string{"aarch64"},
					VendorIDs:       []string{"ALSA-2025:2867"},
					DataSource: &types.DataSource{
						ID:   "alma",
						Name: "AlmaLinux Product Errata",
						URL:  "https://errata.almalinux.org/",
					},
				},
			},
		},
		{
			name:     "old schema, no entries",
			fixtures: []string{"testdata/fixtures/old.yaml", "testdata/fixtures/data-source.yaml"},
			args: args{
				release: "9",
				pkgName: "bind",
				arch:    "aarch64",
			},
			want: []types.Advisory{
				{
					VulnerabilityID: "CVE-2022-0396",
					FixedVersion:    "32:9.16.23-0.9.el9",
					DataSource: &types.DataSource{
						ID:   "alma",
						Name: "AlmaLinux Product Errata",
						URL:  "https://errata.almalinux.org/",
					},
				},
			},
		},
		{
			name:     "broken JSON",
			fixtures: []string{"testdata/fixtures/broken.yaml"},
			args: args{
				release: "9",
				pkgName: "bind",
				arch:    "aarch64",
			},
			wantErr: "json: cannot unmarshal string",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vs := alma.NewVulnSrc()
			vulnsrctest.TestGet(t, vs, vulnsrctest.TestGetArgs{
				Fixtures:   tt.fixtures,
				WantValues: tt.want,
				GetParams: db.GetParams{
					Release: tt.args.release,
					PkgName: tt.args.pkgName,
					Arch:    tt.args.arch,
				},
				WantErr: tt.wantErr,
			})
		})
	}
}
