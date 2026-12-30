package assets

import (
	"strings"
	"testing"
)

func TestParseArgsOffline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		wantDir string
		wantErr string
	}{
		{name: "directory", args: []string{"--offline", "/tmp/assets"}, wantDir: "/tmp/assets"},
		{
			name:    "among other flags",
			args:    []string{"--quiet", "--offline", "/tmp/assets", "--no-colors"},
			wantDir: "/tmp/assets",
		},
		{name: "no value", args: []string{"--offline"}, wantErr: "--offline needs a directory"},
		{name: "empty value", args: []string{"--offline", ""}, wantErr: "--offline needs a directory"},
		{name: "another flag as value", args: []string{"--offline", "--quiet"}, wantErr: "--offline needs a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := parseArgs(tc.args)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("parseArgs() error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseArgs() error = %v", err)
			}
			if cfg.offlineDir != tc.wantDir {
				t.Fatalf("offlineDir = %q, want %q", cfg.offlineDir, tc.wantDir)
			}
		})
	}
}
