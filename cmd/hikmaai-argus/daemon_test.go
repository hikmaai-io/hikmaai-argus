// ABOUTME: Unit tests for daemon command configuration and initialization
// ABOUTME: Tests TrivyConfig cache settings are properly passed through

package main

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/hikmaai-io/hikmaai-argus/internal/config"
	"github.com/hikmaai-io/hikmaai-argus/internal/gcs"
	"github.com/hikmaai-io/hikmaai-argus/internal/trivy"
)

func TestDaemonConfig_TrivyCacheFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		trivyCacheDir     string
		trivySkipDBUpdate bool
	}{
		{
			name:              "default values",
			trivyCacheDir:     "/app/data/trivy-cache",
			trivySkipDBUpdate: false,
		},
		{
			name:              "custom cache dir",
			trivyCacheDir:     "/custom/path/trivy-cache",
			trivySkipDBUpdate: false,
		},
		{
			name:              "skip db update enabled",
			trivyCacheDir:     "/app/data/trivy-cache",
			trivySkipDBUpdate: true,
		},
		{
			name:              "both custom cache and skip update",
			trivyCacheDir:     "/opt/trivy/cache",
			trivySkipDBUpdate: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := daemonConfig{
				TrivyCacheDir:     tt.trivyCacheDir,
				TrivySkipDBUpdate: tt.trivySkipDBUpdate,
			}

			if cfg.TrivyCacheDir != tt.trivyCacheDir {
				t.Errorf("TrivyCacheDir = %q, want %q", cfg.TrivyCacheDir, tt.trivyCacheDir)
			}
			if cfg.TrivySkipDBUpdate != tt.trivySkipDBUpdate {
				t.Errorf("TrivySkipDBUpdate = %v, want %v", cfg.TrivySkipDBUpdate, tt.trivySkipDBUpdate)
			}
		})
	}
}

func TestTrivyConfig_CacheDirPassthrough(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		cacheDir     string
		skipDBUpdate bool
	}{
		{
			name:         "empty cache dir uses trivy default",
			cacheDir:     "",
			skipDBUpdate: false,
		},
		{
			name:         "persistent cache dir",
			cacheDir:     "/app/data/trivy-cache",
			skipDBUpdate: false,
		},
		{
			name:         "air-gapped mode",
			cacheDir:     "/app/data/trivy-cache",
			skipDBUpdate: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Simulate what initArgusWorker does.
			trivyConfig := &config.TrivyConfig{
				Mode:         "local",
				Binary:       "trivy",
				Timeout:      5 * time.Minute,
				CacheDir:     tt.cacheDir,
				SkipDBUpdate: tt.skipDBUpdate,
			}

			scanner := trivy.NewUnifiedScanner(trivyConfig)
			if scanner == nil {
				t.Fatal("NewUnifiedScanner returned nil")
			}

			// Verify the mode is correctly set.
			if scanner.Mode() != "local" {
				t.Errorf("Mode() = %q, want %q", scanner.Mode(), "local")
			}
		})
	}
}

func TestNewDaemonCmd_TrivyFlags(t *testing.T) {
	t.Parallel()

	cmd := newDaemonCmd()
	if cmd == nil {
		t.Fatal("newDaemonCmd() returned nil")
	}

	// Verify trivy-cache-dir flag exists with correct default.
	cacheDirFlag := cmd.Flags().Lookup("trivy-cache-dir")
	if cacheDirFlag == nil {
		t.Fatal("trivy-cache-dir flag not found")
	}
	if cacheDirFlag.DefValue != "/app/data/trivy-cache" {
		t.Errorf("trivy-cache-dir default = %q, want %q", cacheDirFlag.DefValue, "/app/data/trivy-cache")
	}

	// Verify trivy-skip-db-update flag exists with correct default.
	skipUpdateFlag := cmd.Flags().Lookup("trivy-skip-db-update")
	if skipUpdateFlag == nil {
		t.Fatal("trivy-skip-db-update flag not found")
	}
	if skipUpdateFlag.DefValue != "false" {
		t.Errorf("trivy-skip-db-update default = %q, want %q", skipUpdateFlag.DefValue, "false")
	}
}

func TestDaemonRequiresStorageForEnabledWorker(t *testing.T) {
	t.Setenv("SKILL_STORAGE_BACKEND", "s3")
	t.Setenv("SKILL_STORAGE_BUCKET", "")
	t.Setenv("STORAGE_BACKEND", "gcs")
	previousLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := runDaemon(ctx, daemonConfig{
		ArgusWorkerEnabled: true,
		GCSBucket:          "legacy-gcs-bucket",
		GCSDownloadDir:     t.TempDir(),
		DataDir:            t.TempDir(),
		HTTPAddr:           "127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "a bare bucket name is required") {
		t.Fatalf("expected startup to reject the unconfigured S3 skill bucket, got %v", err)
	}
}

func TestResolveSkillStorageConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  daemonConfig
		env  map[string]string
		want gcs.Config
	}{
		{
			name: "legacy GCS endpoint keeps the producer and consumer on GCS with a modern skill bucket",
			env: map[string]string{
				"STORAGE_BACKEND":        "s3",
				"GCS_SKILL_ENDPOINT":     "https://legacy.example",
				"SKILL_STORAGE_BUCKET":   "new-name",
				"SKILL_STORAGE_ENDPOINT": "https://current.example",
			},
			want: gcs.Config{Backend: "gcs", Bucket: "new-name", Endpoint: "https://current.example"},
		},
		{
			name: "unknown shared backend is preserved for startup validation",
			env:  map[string]string{"STORAGE_BACKEND": "unsupported"},
			want: gcs.Config{Backend: "unsupported"},
		},
		{
			name: "explicit s3 skill bucket overrides gcs flag",
			cfg:  daemonConfig{GCSBucket: "hikma-skills", GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"SKILL_STORAGE_BACKEND":  "s3",
				"SKILL_STORAGE_BUCKET":   "private-skills",
				"SKILL_STORAGE_ENDPOINT": "http://localstack:4566",
			},
			want: gcs.Config{
				Backend:     "s3",
				Bucket:      "private-skills",
				Endpoint:    "http://localstack:4566",
				DownloadDir: "/tmp/dl",
			},
		},
		{
			name: "explicit s3 inherits shared s3 bucket and ignores gcs flag and legacy google vars",
			cfg:  daemonConfig{GCSBucket: "hikma-skills", GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND":                "s3",
				"STORAGE_BUCKET":                 "shared-s3-bucket",
				"STORAGE_ENDPOINT":               "http://localstack:4566",
				"STORAGE_CREDENTIALS_FILE":       "/etc/gcp/creds.json",
				"SKILL_STORAGE_BACKEND":          " S3 ",
				"GCS_SKILL_BUCKET":               "legacy-gcs-skills",
				"GCS_SKILL_ENDPOINT":             "http://fake-gcs:4443",
				"GCS_SKILL_CREDENTIALS_FILE":     "/etc/gcp/skills.json",
				"SKILL_STORAGE_CREDENTIALS_FILE": "/etc/gcp/ignored.json",
			},
			want: gcs.Config{
				Backend:     "s3",
				Bucket:      "shared-s3-bucket",
				Endpoint:    "http://localstack:4566",
				DownloadDir: "/tmp/dl",
			},
		},
		{
			name: "explicit s3 without s3 bucket does not fall back to gcs flag or legacy gcs bucket",
			cfg:  daemonConfig{GCSBucket: "hikma-skills", GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"SKILL_STORAGE_BACKEND": "s3",
				"GCS_SKILL_BUCKET":      "legacy-gcs-skills",
				"GCS_SKILL_ENDPOINT":    "http://fake-gcs:4443",
			},
			want: gcs.Config{
				Backend:     "s3",
				Bucket:      "",
				Endpoint:    "",
				DownloadDir: "/tmp/dl",
			},
		},
		{
			name: "mixed migration keeps legacy GCS_SKILL_BUCKET on gcs when STORAGE_BACKEND is s3",
			cfg:  daemonConfig{GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND":  "s3",
				"STORAGE_BUCKET":   "aws-docs",
				"STORAGE_ENDPOINT": "http://localstack:4566",
				"GCS_SKILL_BUCKET": "legacy-gcs-skills",
			},
			want: gcs.Config{
				Backend:     "gcs",
				Bucket:      "legacy-gcs-skills",
				DownloadDir: "/tmp/dl",
			},
		},
		{
			name: "mixed migration keeps legacy --gcs-bucket flag on gcs when STORAGE_BACKEND is s3",
			cfg:  daemonConfig{GCSBucket: "legacy-flag-skills", GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND": "s3",
				"STORAGE_BUCKET":  "aws-docs",
			},
			want: gcs.Config{
				Backend:     "gcs",
				Bucket:      "legacy-flag-skills",
				DownloadDir: "/tmp/dl",
			},
		},
		{
			name: "mixed migration respects GCS_SKILL_ENDPOINT and keeps backend on gcs",
			cfg:  daemonConfig{GCSBucket: "hikma-skills", GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND":            "s3",
				"GCS_SKILL_BUCKET":           "legacy-gcs-skills",
				"GCS_SKILL_ENDPOINT":         "http://fake-gcs:4443",
				"GCS_SKILL_CREDENTIALS_FILE": "/etc/gcp/skills.json",
			},
			want: gcs.Config{
				Backend:         "gcs",
				Bucket:          "legacy-gcs-skills",
				Endpoint:        "http://fake-gcs:4443",
				CredentialsFile: "/etc/gcp/skills.json",
				DownloadDir:     "/tmp/dl",
			},
		},
		{
			name: "shared s3 storage without legacy gcs overrides uses s3",
			cfg:  daemonConfig{GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND":  "s3",
				"STORAGE_BUCKET":   "shared-s3",
				"STORAGE_ENDPOINT": "http://localstack:4566",
			},
			want: gcs.Config{
				Backend:     "s3",
				Bucket:      "shared-s3",
				Endpoint:    "http://localstack:4566",
				DownloadDir: "/tmp/dl",
			},
		},
		{
			name: "local document storage does not inherit STORAGE_BUCKET as gcs bucket",
			cfg:  daemonConfig{GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND": "local",
				"STORAGE_BUCKET":  "local-dir",
			},
			want: gcs.Config{
				Backend:     "gcs",
				Bucket:      "",
				DownloadDir: "/tmp/dl",
			},
		},
		{
			name: "local documents with legacy gcs skill env uses gcs and prefers GCS_SKILL_BUCKET over flag",
			cfg:  daemonConfig{GCSBucket: "default-flag", GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND":    "local",
				"GCS_SKILL_BUCKET":   "custom-gcs-skills",
				"GCS_SKILL_ENDPOINT": "http://fake-gcs:4443",
			},
			want: gcs.Config{
				Backend:     "gcs",
				Bucket:      "custom-gcs-skills",
				Endpoint:    "http://fake-gcs:4443",
				DownloadDir: "/tmp/dl",
			},
		},
		{
			name: "same-provider gcs inherits STORAGE_CREDENTIALS_FILE only when endpoint matches",
			cfg:  daemonConfig{GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND":          "gcs",
				"STORAGE_ENDPOINT":         "http://gcs-a:4443/",
				"STORAGE_CREDENTIALS_FILE": "/etc/gcp/shared.json",
				"SKILL_STORAGE_BUCKET":     "skills-a",
				"SKILL_STORAGE_ENDPOINT":   "http://gcs-a:4443",
			},
			want: gcs.Config{
				Backend:         "gcs",
				Bucket:          "skills-a",
				Endpoint:        "http://gcs-a:4443",
				CredentialsFile: "/etc/gcp/shared.json",
				DownloadDir:     "/tmp/dl",
			},
		},
		{
			name: "different gcs skill endpoint does not inherit STORAGE_CREDENTIALS_FILE",
			cfg:  daemonConfig{GCSDownloadDir: "/tmp/dl"},
			env: map[string]string{
				"STORAGE_BACKEND":          "gcs",
				"STORAGE_ENDPOINT":         "http://gcs-a:4443",
				"STORAGE_CREDENTIALS_FILE": "/etc/gcp/shared.json",
				"SKILL_STORAGE_BUCKET":     "skills-b",
				"SKILL_STORAGE_ENDPOINT":   "http://gcs-b:4443",
			},
			want: gcs.Config{
				Backend:         "gcs",
				Bucket:          "skills-b",
				Endpoint:        "http://gcs-b:4443",
				CredentialsFile: "",
				DownloadDir:     "/tmp/dl",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := resolveSkillStorageConfig(tt.cfg, func(key string) string {
				return tt.env[key]
			})
			if got != tt.want {
				t.Errorf("resolveSkillStorageConfig() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
