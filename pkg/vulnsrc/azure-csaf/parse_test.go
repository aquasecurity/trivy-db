package azurecsaf

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseProductName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    product
		wantErr string
	}{
		{
			name:  "build",
			input: "azl4 kernel 0:6.18.57-1.12.azl4",
			want:  product{pkgName: "kernel", version: "0:6.18.57-1.12.azl4"},
		},
		{
			name:  "range",
			input: "<azl4 openssl 1:3.5.4-14.azl4",
			want:  product{pkgName: "openssl", version: "1:3.5.4-14.azl4"},
		},
		{
			name:    "Azure Linux 3.0",
			input:   "azl3 kernel 0:6.6.157.1-1.azl3",
			wantErr: "unexpected product name",
		},
		{
			name:    "no version",
			input:   "azl4 kernel",
			wantErr: "unexpected product name",
		},
		{
			name:    "invalid version",
			input:   "azl4 kernel latest",
			wantErr: "invalid version",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseProductName(tt.input)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseVendorFix(t *testing.T) {
	const url = ":Security Update:https://learn.microsoft.com/en-us/azure/azure-linux/tutorial-azure-linux-upgrade"
	tests := []struct {
		name    string
		details string
		want    string
		wantErr string
	}{
		{
			name:    "version",
			details: "0:6.18.62-1.1.azl4" + url,
			want:    "0:6.18.62-1.1.azl4",
		},
		{
			name:    "doubled zero epoch",
			details: "0:0:0.5.3-66.git20230121.azl4" + url,
			want:    "0:0.5.3-66.git20230121.azl4",
		},
		{
			name:    "zero epoch before the real one",
			details: "0:1:30.2-17.azl4" + url,
			want:    "1:30.2-17.azl4",
		},
		{
			name:    "doubled epoch",
			details: "4:4:7.92-12.azl4" + url,
			want:    "4:7.92-12.azl4",
		},
		{
			name:    "doubled suffix",
			details: "0:1:4.8.7-84.azl4.azl4" + url,
			want:    "1:4.8.7-84.azl4",
		},
		{
			name:    "suffix in the release",
			details: "11:11:20230311-95.azl4.2.azl4" + url,
			want:    "11:20230311-95.azl4.2.azl4",
		},
		{
			name:    "no version",
			details: "Security Update:https://learn.microsoft.com/en-us/azure/azure-linux/tutorial-azure-linux-upgrade",
			wantErr: "invalid version",
		},
		{
			name:    "only URL",
			details: "https://support.microsoft.com/help/5083769",
			wantErr: "invalid version",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseVendorFix(tt.details)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCompareDocuments(t *testing.T) {
	older := time.Date(2026, 6, 28, 1, 40, 56, 0, time.UTC)
	newer := time.Date(2026, 11, 16, 22, 15, 15, 0, time.UTC)
	tests := []struct {
		name string
		a    cveDocument
		b    cveDocument
		want int
	}{
		{
			name: "later date in an earlier folder",
			a:    cveDocument{path: "2023/msrc_cve-2023-1386.json", releaseDate: newer},
			b:    cveDocument{path: "2025/msrc_cve-2023-1386.json", releaseDate: older},
			want: 1,
		},
		{
			name: "earlier date in a later folder",
			a:    cveDocument{path: "2025/msrc_cve-2023-1386.json", releaseDate: older},
			b:    cveDocument{path: "2023/msrc_cve-2023-1386.json", releaseDate: newer},
			want: -1,
		},
		{
			name: "same date in a later folder",
			a:    cveDocument{path: "2025/msrc_cve-2023-1386.json", releaseDate: newer},
			b:    cveDocument{path: "2023/msrc_cve-2023-1386.json", releaseDate: newer},
			want: 1,
		},
		{
			name: "no date",
			a:    cveDocument{path: "2025/msrc_cve-2023-1386.json"},
			b:    cveDocument{path: "2023/msrc_cve-2023-1386.json", releaseDate: older},
			want: -1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, compareDocuments(tt.a, tt.b))
		})
	}
}
