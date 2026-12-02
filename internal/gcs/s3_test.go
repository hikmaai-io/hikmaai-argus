package gcs

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
