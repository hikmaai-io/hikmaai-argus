package gcs

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestS3SkillArchive(t *testing.T) {
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/skills/owner/sample.zip" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Errorf("unexpected S3 request %s %s", r.Method, r.URL.Path)
		}
		_, _ = io.WriteString(w, "benign fixture")
	}))
	defer server.Close()
	c, err := NewClient(context.Background(), Config{Backend: "s3", Bucket: "skills", Endpoint: server.URL, DownloadDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	uri := "s3://skills/owner/sample.zip"
	if !ValidateOrganizationPath(uri, "owner") || ValidateOrganizationPath(uri, "other") {
		t.Fatal("tenant scope mismatch")
	}
	for _, bad := range []string{"s3://other/owner/sample.zip", "gs://skills/owner/sample.zip", "s3://skills/owner/../other/sample.zip"} {
		if _, err := c.DownloadFromURI(context.Background(), bad, "job", ""); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("rejected URI reached the bucket")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("benign fixture")))
	result, err := c.DownloadFromURI(context.Background(), uri, "job", digest)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(result.LocalPath)
	if err != nil || string(contents) != "benign fixture" {
		t.Fatal("archive did not round-trip")
	}
	if err := VerifyChecksum(result.LocalPath, result.Checksum); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DownloadFromURI(context.Background(), uri, "mismatch", strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected a digest mismatch")
	}
	files, err := os.ReadDir(filepath.Join(c.downloadDir, "mismatch"))
	if err != nil || len(files) != 0 {
		t.Fatalf("mismatched bytes left on disk: %v, %v", files, err)
	}
}

func TestCanonicalUploadVerifiesDigestForLegacyJob(t *testing.T) {
	payload := "skill@2"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	client := &Client{
		scheme: "gs", bucket: "skills", downloadDir: t.TempDir(),
		openObject: func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(payload)), nil
		},
	}
	uri := "gs://skills/org/skills/upload-sha256-" + digest + ".zip"
	if _, err := client.DownloadFromURI(context.Background(), uri, "job", ""); err != nil {
		t.Fatal(err)
	}
	payload += "-updated"
	if _, err := client.DownloadFromURI(context.Background(), uri, "revision", ""); err == nil {
		t.Fatal("expected the immutable key to bind the downloaded revision")
	}
	if _, err := client.DownloadFromURI(context.Background(), "gs://skills/org/plugin@2.zip", "legacy", ""); err != nil {
		t.Fatalf("legacy versioned filename: %v", err)
	}
}
