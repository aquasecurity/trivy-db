package amazon_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/utils"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/amazon"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrctest"
)

func TestMain(m *testing.M) {
	utils.Quiet = true
	os.Exit(m.Run())
}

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
					Key: []string{"data-source", "amazon linux 1"},
					Value: types.DataSource{
						ID:   vulnerability.Amazon,
						Name: "Amazon Linux Security Center",
						URL:  "https://alas.aws.amazon.com/",
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2018-17456", "amazon linux 1", "git"},
					Value: types.Advisory{
						FixedVersion: "2.14.5-1.59.amzn1",
						Severity:     types.SeverityHigh,
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2018-17456", "amazon linux 1", "git-debuginfo"},
					Value: types.Advisory{
						FixedVersion: "1:2.14.5-1.59.amzn1",
						Severity:     types.SeverityHigh,
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2021-22543", "amazon linux 2", "kernel"},
					Value: types.Advisory{
						FixedVersion: "4.14.243-185.433.amzn2",
						Severity:     types.SeverityLow,
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2021-22543", "amazon linux 2", "kernel-headers"},
					Value: types.Advisory{
						FixedVersion: "4.14.243-185.433.amzn2",
						Severity:     types.SeverityLow,
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2018-17456", "amazon"},
					Value: types.VulnerabilityDetail{
						Severity:    3,
						Description: "Package updates are available for Amazon Linux AMI that fix the following vulnerabilities:\nCVE-2018-17456:\n\tGit before 2.14.5, 2.15.x before 2.15.3, 2.16.x before 2.16.5, 2.17.x before 2.17.2, 2.18.x before 2.18.1, and 2.19.x before 2.19.1 allows remote code execution during processing of a recursive &quot;git clone&quot; of a superproject if a .gitmodules file has a URL field beginning with a &#039;-&#039; character.\n1636619: \nCVE-2018-17456 git: arbitrary code execution via .gitmodules\n",
						References:  []string{"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-17456"},
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2021-22543", "amazon"},
					Value: types.VulnerabilityDetail{
						Severity:    1,
						Description: "Package updates are available for Amazon Linux 2 that fix the following vulnerabilities:\nCVE-2021-22543:\n\tA flaw was found in the Linux kernel's KVM implementation, where improper handing of the VM_IO|VM_PFNMAP VMAs in KVM bypasses RO checks and leads to pages being freed while still accessible by the VMM and guest. This flaw allows users who can start and control a VM to read/write random pages of memory, resulting in local privilege escalation. The highest threat from this vulnerability is to confidentiality, integrity, and system availability.\n1965461: CVE-2021-22543 kernel: Improper handling of VM_IO|VM_PFNMAP vmas in KVM can bypass RO checks\n",
						References:  []string{"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-22543"},
					},
				},
				{
					Key: []string{"data-source", "amazon linux 2022"},
					Value: types.DataSource{
						ID:   vulnerability.Amazon,
						Name: "Amazon Linux Security Center",
						URL:  "https://alas.aws.amazon.com/",
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2021-44228", "amazon linux 2022", "log4j"},
					Value: types.Advisory{
						FixedVersion: "2.15.0-1.amzn2022.0.1",
						Severity:     types.SeverityCritical,
					},
				},
				{
					Key: []string{"data-source", "amazon linux 2027"},
					Value: types.DataSource{
						ID:   vulnerability.Amazon,
						Name: "Amazon Linux Security Center",
						URL:  "https://alas.aws.amazon.com/",
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2026-56132", "amazon linux 2027", "expat"},
					Value: types.Advisory{
						FixedVersion: "2.8.1-1.amzn2027",
						Severity:     types.SeverityHigh,
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2026-56132", "amazon"},
					Value: types.VulnerabilityDetail{
						Severity:    3,
						Description: "In libexpat before 2.8.2, there is a heap-based buffer overflow in doProlog in xmlparse.c because scaffold backing array reallocation is mishandled when there is data-structure sharing across parsers. (CVE-2026-56132)",
						References: []string{
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56132",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56406",
						},
					},
				},
			},
		},
		{
			// A CVE in several ALAS with different severities.
			// ALAS2023-2025-1189 (Important) and ALAS2023-2025-991 (Medium) fix microcode_ctl in the same release,
			// and ALAS2023-2025-991.json is read last. ALAS2023-2026-3421 (Important) and ALAS2027-2026-209 (Medium)
			// fix libsoup3 in different releases. The highest severity wins, whatever the order.
			name: "CVE in several advisories",
			dir:  filepath.Join("testdata", "multiple"),
			wantValues: []vulnsrctest.WantValues{
				{
					Key: []string{"advisory-detail", "CVE-2024-28956", "amazon linux 2023", "microcode_ctl"},
					Value: types.Advisory{
						FixedVersion: "2:2.1-53.amzn2023.0.12",
						Severity:     types.SeverityHigh,
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2024-28956", "amazon"},
					Value: types.VulnerabilityDetail{
						Severity:    types.SeverityHigh,
						Description: "Package updates are available for Amazon Linux 2023 that fix the following vulnerabilities:\nCVE-2025-20109:\n\tImproper Isolation or Compartmentalization in the stream cache mechanism for some Intel(R) Processors may allow an authenticated user to potentially enable escalation of privilege via local access.\n\nCVE-2025-20103:\n\tPotential security vulnerabilities in some Intel® Processors may allow denial of service. Intel is releasing microcode updates to mitigate these potential vulnerabilities. \n\nAdvisory: https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01244.html\n\nCVE-2025-20054:\n\tPotential security vulnerabilities in some Intel® Processors may allow denial of service. Intel is releasing microcode updates to mitigate these potential vulnerabilities. \n\nAdvisory: https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01244.html\n\nCVE-2024-45332:\n\tPotential security vulnerabilities in some Intel® Processor indirect branch predictors may allow information disclosure. Intel is releasing microcode updates to mitigate these potential vulnerabilities.\n\nAdvisory: https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01247.html\n\nCVE-2024-28956:\n\tA potential security vulnerability in some Intel® Processors may allow information disclosure. Intel is releasing microcode updates and prescriptive guidance to mitigate this potential vulnerability.\n\nInfo: https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01153.html\n",
						References: []string{
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-28956",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-45332",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-20054",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-20103",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-20109",
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2026-102555", "amazon linux 2023", "libsoup3"},
					Value: types.Advisory{
						FixedVersion: "3.7.3-1.amzn2023",
						Severity:     types.SeverityHigh,
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2026-102555", "amazon linux 2027", "libsoup3"},
					Value: types.Advisory{
						FixedVersion: "3.7.3-1.amzn2027",
						Severity:     types.SeverityMedium,
					},
				},
				{
					Key: []string{"vulnerability-detail", "CVE-2026-102555", "amazon"},
					Value: types.VulnerabilityDetail{
						Severity:    types.SeverityHigh,
						Description: "Package updates are available for Amazon Linux 2023 that fix the following vulnerabilities:\nCVE-2026-66338:\n\tA flaw was found in libsoup. The chunked transfer encoding parser uses a permissive parsing function for chunk sizes that silently accepts inputs violating RFC 9112, including leading whitespace, plus sign prefixes, and trailing invalid characters. When libsoup operates behind a strict frontend proxy, this parsing differential can be exploited to smuggle HTTP requests.\n\nCVE-2026-66337:\n\tA flaw was found in libsoup. An unsigned integer underflow in the soup_filter_input_stream_read_until() function causes a heap buffer over-read when parsing multipart HTTP responses. A malicious HTTP server can exploit this by sending a crafted multipart response, potentially causing the client application to crash or disclose sensitive heap memory.\n\nCVE-2026-103399:\n\tA flaw was found in SoupServer (libsoup). When an HTTP/1.x client sends a request with Expect: 100-continue and a request body, and SoupServer returns an early final (non-1xx) response before the body is read, the server neither drains the declared body bytes nor closes the connection. On a keep-alive connection, those leftover bytes are interpreted as a subsequent HTTP request. A remote, unauthenticated attacker can place a complete HTTP request in the body and cause SoupServer to process that smuggled request, leading to unintended request handling.\n\nCVE-2026-102560:\n\tA flaw was found in libsoup. When the permessage-deflate WebSocket extension compresses a very large outgoing message, truncated size calculations used for GByteArray growth could wrap, causing zlib to write past the allocated buffer and resulting in a heap buffer overflow.\n\nCVE-2026-102559:\n\tA flaw was found in libsoup. When constructing a masked WebSocket client frame for a very large outgoing payload, size values passed to GByteArray allocation APIs could be truncated while the masking routine still used the full length, causing a heap buffer overflow.\n\nCVE-2026-102558:\n\tA flaw was found in libsoup. When max-incoming-payload-size is unlimited (0), SoupWebsocketConnection could grow its incoming GByteArray based on an attacker-controlled frame length until the length wrapped, causing a heap buffer overflow while reading frame data.\n\nCVE-2026-102557:\n\tA flaw was found in libsoup. When reassembling fragmented WebSocket messages into a GByteArray, libsoup did not adequately cap total message size against the limits of the underlying buffer type. A remote peer could send fragments that caused size truncation while the implementation still used the full length, leading to heap corruption or a crash.\n\nCVE-2026-102556:\n\tA flaw was found in libsoup. When handling an incoming WebSocket Pong frame, SoupWebsocketConnection emitted the ::pong signal with a GByteArray pointer even though the signal is declared to pass a GBytes. Applications connecting a handler that follows the documented GBytes API can trigger heap corruption or a crash upon receiving a crafted Pong.\n\nCVE-2026-102555:\n\tA flaw was found in libsoup. The soup_uri_decode_data_uri() function incorrectly treated base64 data-URI payloads as NUL-terminated strings when calling g_base64_decode_inplace(). If the percent-decoded payload contained embedded NUL bytes, the decoded length could remain uninitialized and be used as the size of the returned GBytes. This can lead to an out-of-bounds read or application crash when processing a crafted data URI.\n",
						References: []string{
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-102555",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-102556",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-102557",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-102558",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-102559",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-102560",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-103399",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-66337",
							"http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-66338",
						},
					},
				},
				{
					Key: []string{"advisory-detail", "CVE-2026-102560", "amazon linux 2027", "libsoup3"},
					Value: types.Advisory{
						FixedVersion: "3.7.3-1.amzn2027",
						Severity:     types.SeverityMedium,
					},
				},
			},
		},
		{
			name:    "sad path",
			dir:     filepath.Join("testdata", "sad"),
			wantErr: "json decode error",
		},
		{
			name:    "no such directory",
			dir:     filepath.Join("testdata", "nosuch"),
			wantErr: "no such file or directory",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vs := amazon.NewVulnSrc()
			vulnsrctest.TestUpdate(t, vs, vulnsrctest.TestUpdateArgs{
				Dir:        tt.dir,
				WantValues: tt.wantValues,
				WantErr:    tt.wantErr,
			})
		})
	}
}

func TestVulnSrc_Get(t *testing.T) {
	tests := []struct {
		name     string
		fixtures []string
		version  string
		pkgName  string
		want     []types.Advisory
		wantErr  string
	}{
		{
			name:     "happy path",
			fixtures: []string{"testdata/fixtures/happy.yaml"},
			version:  "1",
			pkgName:  "curl",
			want:     []types.Advisory{{VulnerabilityID: "CVE-2019-0001", FixedVersion: "0.1.2"}},
		},
		{
			name:     "no advisories are returned",
			fixtures: []string{"testdata/fixtures/happy.yaml"},
			version:  "2",
			pkgName:  "curl",
		},
		{
			name:     "GetAdvisories returns an error",
			version:  "1",
			pkgName:  "curl",
			fixtures: []string{"testdata/fixtures/sad.yaml"},
			wantErr:  "json unmarshal error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vs := amazon.NewVulnSrc()
			vulnsrctest.TestGet(t, vs, vulnsrctest.TestGetArgs{
				Fixtures:   tt.fixtures,
				WantValues: tt.want,
				GetParams: db.GetParams{
					Release: tt.version,
					PkgName: tt.pkgName,
				},
				WantErr: tt.wantErr,
			})
		})
	}
}
