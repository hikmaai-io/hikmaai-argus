package gcs

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialedEndpointUsesAuthenticatedJSONReads(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"test-access","expires_in":3600,"token_type":"Bearer"}`)
		case "/storage/v1/b/skills/o/org/plugin@2.zip":
			if r.Header.Get("Authorization") != "Bearer test-access" || r.URL.Query().Get("alt") != "media" {
				t.Error("object read requires the configured identity and JSON media endpoint")
			}
			io.WriteString(w, "example")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	subject := filepath.Join(dir, "identity")
	if err := os.WriteFile(subject, []byte("example-identity"), 0600); err != nil {
		t.Fatal(err)
	}
	creds, err := json.Marshal(map[string]any{
		"type": "external_account", "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/test/providers/test",
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "token_url": server.URL + "/token",
		"credential_source": map[string]string{"file": subject},
	})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "credentials.json")
	if err := os.WriteFile(file, creds, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STORAGE_EMULATOR_HOST", "127.0.0.1:1")
	client, err := NewClient(context.Background(), Config{
		Bucket: "skills", DownloadDir: dir, Endpoint: server.URL + "/storage/v1/", CredentialsFile: file,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if client.IsEmulatorMode() {
		t.Fatal("configured credentials were ignored")
	}
	if _, err := client.DownloadFromURI(context.Background(), "gs://skills/org/plugin@2.zip", "job", ""); err != nil {
		t.Fatal(err)
	}
}
