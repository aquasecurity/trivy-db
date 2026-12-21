package redhatcsaf

import (
	"maps"
	"path/filepath"
	"testing"
	"time"

	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/types"
)

func TestParser_Parse(t *testing.T) {
	tests := []struct {
		name           string
		dir            string
		wantCPEs       []string
		wantAdvisories map[Bucket]RawEntries
		wantErr        string
	}{
		{
			name: "happy path",
			dir:  "testdata/happy",
			wantCPEs: []string{
				"cpe:/o:redhat:enterprise_linux:8::baseos",
				"cpe:/o:redhat:enterprise_linux:9::baseos",
			},
			wantAdvisories: map[Bucket]RawEntries{
				{
					Package: Package{
						Name: "affected-package",
					},
					VulnerabilityID: "CVE-2024-9999",
				}: {
					{
						FixedVersion: "1.0.0",
						Arch:         "",
						Severity:     types.SeverityHigh,
						CPE:          csaf.CPE("cpe:/o:redhat:enterprise_linux:9::baseos"),
					},
				},
				{
					Package: Package{
						Name: "pam",
					},
					VulnerabilityID: "RHSA-2024:9941",
				}: {
					{
						FixedVersion: "1.5.1-21.el9_5",
						Arch:         "x86_64",
						Alias:        "CVE-2024-10041",
						Status:       0, // omitted
						Severity:     types.SeverityMedium,
						CPE:          csaf.CPE("cpe:/o:redhat:enterprise_linux:9::baseos"),
					},
					{
						FixedVersion: "1.5.1-21.el9_5",
						Arch:         "aarch64",
						Alias:        "CVE-2024-10041",
						Status:       0, // omitted
						Severity:     types.SeverityMedium,
						CPE:          csaf.CPE("cpe:/o:redhat:enterprise_linux:9::baseos"),
					},
				},
				{
					Package: Package{
						Name: "test-package",
					},
					VulnerabilityID: "RHSA-2024:9999",
				}: {
					{
						FixedVersion: "1:1.0.0-1.el9",
						Arch:         "x86_64",
						Alias:        "CVE-2024-9999",
						Severity:     types.SeverityHigh,
						CPE:          csaf.CPE("cpe:/o:redhat:enterprise_linux:9::baseos"),
					},
				},
			},
		},
		{
			// cve-2024-10041 from testdata/happy, split by the vuln-list-update algorithm with smaller limits for branches, relationships and the product arrays of the vulnerability than for document.json.
			// Its document.json is the largest part, so with a single limit, every other part would stay in one file, and the remediations used by the parser would not be split.
			// The parts are merged back, so the advisories are the same as for this CVE in the happy path.
			name: "split document",
			dir:  filepath.Join("testdata", "split-document"),
			wantCPEs: []string{
				"cpe:/o:redhat:enterprise_linux:9::baseos",
			},
			wantAdvisories: map[Bucket]RawEntries{
				{
					Package: Package{
						Name: "pam",
					},
					VulnerabilityID: "RHSA-2024:9941",
				}: {
					{
						FixedVersion: "1.5.1-21.el9_5",
						Arch:         "x86_64",
						Alias:        "CVE-2024-10041",
						Severity:     types.SeverityMedium,
						CPE:          csaf.CPE("cpe:/o:redhat:enterprise_linux:9::baseos"),
					},
					{
						FixedVersion: "1.5.1-21.el9_5",
						Arch:         "aarch64",
						Alias:        "CVE-2024-10041",
						Severity:     types.SeverityMedium,
						CPE:          csaf.CPE("cpe:/o:redhat:enterprise_linux:9::baseos"),
					},
				},
			},
		},
		{
			name:    "empty CVE ID",
			dir:     filepath.Join("testdata", "empty-cve"),
			wantErr: "does not match ^CVE-[0-9]{4}-[0-9]{4,}",
		},
		{
			name:    "no vulnerabilities",
			dir:     filepath.Join("testdata", "no-vulnerabilities"),
			wantErr: "invalid number of vulnerabilities",
		},
		{
			name:    "no CSAF VEX dir",
			dir:     filepath.Join("testdata", "no-csaf-vex"),
			wantErr: "no such file or directory",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parser := NewParser("", "csaf-vex", "cpe")
			err := parser.Parse(tt.dir)

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)

			// Verify CPE list
			cpeList := parser.CPEList()
			for _, wantCPE := range tt.wantCPEs {
				assert.Contains(t, cpeList, wantCPE)
			}

			// Collect advisories
			gotAdvisories := maps.Collect(parser.Advisories())

			// Verify advisories
			assert.Equal(t, tt.wantAdvisories, gotAdvisories)
		})
	}
}

func TestParseRemediationDateTime(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    time.Time
		wantErr bool
	}{
		{
			name:  "valid RFC3339 with Z",
			input: "2024-12-18T09:14:23Z",
			want:  time.Date(2024, 12, 18, 9, 14, 23, 0, time.UTC),
		},
		{
			name:  "valid RFC3339 with timezone offset",
			input: "2025-01-01T00:00:00+00:00",
			want:  time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			name:    "invalid timestamp",
			input:   "not-a-date",
			wantErr: true,
		},
		{
			name:    "empty string",
			input:   "",
			wantErr: true,
		},
		{
			name:    "wrong format (date only)",
			input:   "2024-12-18",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseRemediationDateTime(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.True(t, got.Equal(tt.want), "got %v want %v", got, tt.want)
		})
	}
}

func TestParser_DetectStatus(t *testing.T) {
	tests := []struct {
		name     string
		category csaf.RemediationCategory
		details  string
		want     types.Status
	}{
		{
			name:     "vendor fix",
			category: csaf.CSAFRemediationCategoryVendorFix,
			want:     types.StatusFixed,
		},
		{
			name:     "end of life",
			category: csaf.CSAFRemediationCategoryNoFixPlanned,
			details:  "Out of support scope",
			want:     types.StatusEndOfLife,
		},
		{
			name:     "will not fix",
			category: csaf.CSAFRemediationCategoryNoFixPlanned,
			details:  "Will not fix",
			want:     types.StatusWillNotFix,
		},
		{
			name:     "affected",
			category: csaf.CSAFRemediationCategoryNoneAvailable,
			details:  "Affected",
			want:     types.StatusAffected,
		},
		{
			name:     "fix deferred",
			category: csaf.CSAFRemediationCategoryNoneAvailable,
			details:  "Deferred",
			want:     types.StatusFixDeferred,
		},
		{
			name:     "unknown",
			category: "unknown",
			want:     types.StatusUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parser := NewParser("", "csaf-vex", "cpe")
			remediation := &csaf.Remediation{
				Category: &tt.category,
				Details:  &tt.details,
			}

			got := parser.detectStatus(remediation)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParser_Description(t *testing.T) {
	parser := NewParser()
	require.NoError(t, parser.Parse(filepath.Join("testdata", "vuln-list-redhat")))

	assert.Equal(t,
		"A vulnerability was found in PAM. The secret information is stored in memory, where the attacker can trigger the victim program to execute.",
		parser.Description("RHSA-2024:9941"),
	)
	// RHSA-2024:9999 is fixed by multiple CVEs; keep the description from the first document processed.
	assert.Equal(t, "Description from CVE-2024-11111 (stored for RHSA-2024:9999)", parser.Description("RHSA-2024:9999"))
	assert.Equal(t, "Description from CVE-2024-11111 (stored for RHSA-2024:9999)", parser.Description("CVE-2024-11111"))
	assert.Equal(t, "Description from CVE-2024-22222 (not stored for RHSA-2024:9999)", parser.Description("CVE-2024-22222"))
	assert.Empty(t, parser.Description("CVE-NONEXISTENT"))
}
