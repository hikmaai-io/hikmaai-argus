// ABOUTME: Unit tests for S3 skill archive downloads, endpoint handling, and digest checks.
// ABOUTME: Verifies tenant/bucket pinning, AWS_ENDPOINT_URL path-style mode, and atomic digest enforcement.

package gcs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	for _, bad := range []string{"s3://other/owner/sample.zip", "gs://skills/owner/sample.zip", "s3://skills/owner/../other/sample.zip", "s3://skills/."} {
		if _, err := c.DownloadFromURI(context.Background(), bad, "job"); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("rejected URI reached the bucket")
	}
	result, err := c.DownloadFromURI(context.Background(), uri, "job")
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
}

func TestCanonicalUploadVerifiesDigestForLegacyJob(t *testing.T) {
	payload := "skill@2"
	sum := sha256.Sum256([]byte(payload))
	digest := hex.EncodeToString(sum[:])
	var reads int
	client := &Client{
		scheme: "gs", bucket: "skills", downloadDir: t.TempDir(),
		openObject: func(context.Context, string) (io.ReadCloser, error) {
			reads++
			return io.NopCloser(strings.NewReader(payload)), nil
		},
	}
	uri := "gs://skills/org/skills/upload-sha256-" + digest + ".zip"
	if _, err := client.DownloadFromURIWithDigest(t.Context(), uri, "conflict", strings.Repeat("0", 64)); err == nil || reads != 0 {
		t.Fatalf("conflicting producer and key digests must fail before storage access: reads=%d, err=%v", reads, err)
	}
	if _, err := client.DownloadFromURI(t.Context(), uri, "job"); err != nil {
		t.Fatal(err)
	}
	payload += "-updated"
	if _, err := client.DownloadFromURI(t.Context(), uri, "revision"); err == nil {
		t.Fatal("expected the immutable key to bind the downloaded revision")
	}
	if _, err := client.DownloadFromURI(t.Context(), "gs://skills/org/plugin@2.zip", "legacy"); err != nil {
		t.Fatalf("legacy versioned filename: %v", err)
	}
}

func TestDownloadFromURIWithDigest(t *testing.T) {
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	const payload = "benign archive payload"
	sum := sha256.Sum256([]byte(payload))
	goodDigest := hex.EncodeToString(sum[:])
	wrongDigest := strings.Repeat("0", 64)

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, payload)
	}))
	defer server.Close()

	downloadDir := t.TempDir()
	c, err := NewClient(context.Background(), Config{Backend: "s3", Bucket: "skills", Endpoint: server.URL, DownloadDir: downloadDir})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	uri := "s3://skills/owner/sample.zip"

	// Malformed expected digest must fail closed before reaching storage.
	if _, err := c.DownloadFromURIWithDigest(context.Background(), uri, "job-bad-digest", "not-a-sha256"); err == nil {
		t.Fatal("accepted malformed expected digest")
	}
	if calls.Load() != 0 {
		t.Fatal("malformed digest still triggered storage request")
	}

	// Mismatched digest must fail and never publish the destination file or leave temp files.
	if _, err := c.DownloadFromURIWithDigest(context.Background(), uri, "job-mismatch", wrongDigest); err == nil {
		t.Fatal("accepted mismatched archive digest")
	}
	dest := filepath.Join(downloadDir, "job-mismatch", "sample.zip")
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("tampered archive was published at %s", dest)
	}
	entries, err := os.ReadDir(downloadDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected no files or job directories after digest mismatch: %v, %v", entries, err)
	}

	// Matching digest succeeds and publishes the archive atomically.
	result, err := c.DownloadFromURIWithDigest(context.Background(), uri, "job-match", goodDigest)
	if err != nil {
		t.Fatalf("DownloadFromURIWithDigest() error = %v", err)
	}
	if result.Checksum != goodDigest {
		t.Fatalf("Checksum = %q, want %q", result.Checksum, goodDigest)
	}
	contents, err := os.ReadFile(result.LocalPath)
	if err != nil || string(contents) != payload {
		t.Fatalf("archive contents mismatch: %q, err=%v", string(contents), err)
	}
}

func TestS3SkillArchive_AWSEndpointURLAndNormalizedBackend(t *testing.T) {
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_ENDPOINT_URL_S3", " \t")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/skills/owner/sample.zip" {
			t.Errorf("expected path-style request /skills/owner/sample.zip, got %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", " "+server.URL+" ")

	c, err := NewClient(context.Background(), Config{
		Backend:     " S3 ",
		Bucket:      "skills",
		DownloadDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer c.Close()

	res, err := c.DownloadFromURI(context.Background(), "s3://skills/owner/sample.zip", "job-endpoint")
	if err != nil {
		t.Fatalf("DownloadFromURI() error = %v", err)
	}
	if res.Size != 2 {
		t.Fatalf("Size = %d, want 2", res.Size)
	}
}

func TestCustomS3EndpointRejectsRedirect(t *testing.T) {
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/skills/org/archive.zip" {
			t.Error("S3 client followed the storage redirect")
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	c, err := NewClient(t.Context(), Config{Backend: "s3", Bucket: "skills", Endpoint: server.URL, DownloadDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.DownloadFromURI(t.Context(), "s3://skills/org/archive.zip", "job"); err == nil {
		t.Fatal("expected the custom endpoint redirect to be rejected")
	}
}
