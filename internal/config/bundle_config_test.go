package config

import (
	"strings"
	"testing"
)

func TestConfig_MaxFilesPerBundle(t *testing.T) {
	clearEnvVars(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.GetMaxFilesPerBundle(); got != 10 {
		t.Fatalf("default MaxFilesPerBundle = %d, want 10", got)
	}

	t.Setenv("MAX_FILES_PER_BUNDLE", "25")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load(25): %v", err)
	}
	if got := cfg.GetMaxFilesPerBundle(); got != 25 {
		t.Fatalf("MaxFilesPerBundle = %d, want 25", got)
	}

	for _, bad := range []string{"0", "-1", "101"} {
		t.Setenv("MAX_FILES_PER_BUNDLE", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MAX_FILES_PER_BUNDLE") {
			t.Errorf("MAX_FILES_PER_BUNDLE=%s: err = %v, want a MAX_FILES_PER_BUNDLE error", bad, err)
		}
	}
}

func TestBundleLimitWarnings(t *testing.T) {
	clearEnvVars(t)
	tests := []struct {
		name           string
		files          string
		upload         string
		download       string
		wantLowSetting []string
	}{
		{"limits cover a full bundle", "10", "10", "50", nil},
		{"upload limit too low", "100", "50", "300", []string{"RATE_LIMIT_UPLOAD"}},
		{"both limits too low", "100", "20", "50", []string{"RATE_LIMIT_UPLOAD", "RATE_LIMIT_DOWNLOAD"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("MAX_FILES_PER_BUNDLE", tt.files)
			t.Setenv("RATE_LIMIT_UPLOAD", tt.upload)
			t.Setenv("RATE_LIMIT_DOWNLOAD", tt.download)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			warnings := cfg.BundleLimitWarnings()
			if len(warnings) != len(tt.wantLowSetting) {
				t.Fatalf("got %d warnings %q, want %d", len(warnings), warnings, len(tt.wantLowSetting))
			}
			limits := map[string]string{"RATE_LIMIT_UPLOAD": tt.upload, "RATE_LIMIT_DOWNLOAD": tt.download}
			for i, setting := range tt.wantLowSetting {
				for _, want := range []string{setting, limits[setting], "MAX_FILES_PER_BUNDLE", tt.files} {
					if !strings.Contains(warnings[i], want) {
						t.Errorf("warning %q does not contain %q", warnings[i], want)
					}
				}
			}
		})
	}
}

// Limits saved in the dashboard replace those from the environment.
func TestBundleLimitWarnings_SavedLimit(t *testing.T) {
	clearEnvVars(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.SetRateLimitUpload(5); err != nil {
		t.Fatalf("SetRateLimitUpload: %v", err)
	}
	warnings := cfg.BundleLimitWarnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "RATE_LIMIT_UPLOAD (5 per hour)") {
		t.Fatalf("got %q, want one warning about RATE_LIMIT_UPLOAD (5 per hour)", warnings)
	}
}
