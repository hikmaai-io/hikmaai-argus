package gcs

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialedEndpointUsesAuthenticatedJSONReads(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"test-access","expires_in":3600,"token_type":"Bearer"}`)
		case "/storage/v1/b/skills/o/org/plugin@2.zip":
			if r.Header.Get("Authorization") != "Bearer test-access" || r.URL.Query().Get("alt") != "media" {
				t.Error("object read requires the configured identity and JSON media endpoint")
			}
			io.WriteString(w, "example")
		case "/storage/v1/b/skills/o/org/redirect.zip":
			http.Redirect(w, r, "/redirected", http.StatusFound)
		case "/redirected":
			t.Error("authenticated object read followed a redirect")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	// The SDK clones the default transport. Trust only the local test server.
	previous := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previous })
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
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", file)
	for _, tt := range []struct{ name, credentials string }{
		{"credential file", file},
		{"application default credentials", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, err := NewClient(t.Context(), Config{
				Bucket: "skills", DownloadDir: t.TempDir(), Endpoint: server.URL + "/storage/v1/", CredentialsFile: tt.credentials,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if client.IsEmulatorMode() {
				t.Fatal("custom HTTPS endpoint requires authentication")
			}
			if _, err := client.DownloadFromURI(t.Context(), "gs://skills/org/plugin@2.zip", "job"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.DownloadFromURI(t.Context(), "gs://skills/org/redirect.zip", "redirect"); err == nil {
				t.Fatal("accepted a redirect from the archive endpoint")
			}
		})
	}
}

func TestGCSEmulatorEndpoint(t *testing.T) {
	for _, endpoint := range []string{"localhost:4443", "http://localhost:4443", "HTTP://localhost:4443"} {
		cfg := Config{Bucket: "skills", DownloadDir: t.TempDir(), Endpoint: endpoint}
		client, err := NewClient(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !client.IsEmulatorMode() {
			t.Errorf("expected anonymous emulator mode for %s", endpoint)
		}
		client.Close()
		cfg.CredentialsFile = "identity.json"
		if _, err := NewClient(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "HTTPS") {
			t.Errorf("expected an HTTPS requirement for credentials with %s, got %v", endpoint, err)
		}
	}
}

func TestGCSEmulatorRejectsExplicitCredentials(t *testing.T) {
	t.Setenv("STORAGE_EMULATOR_HOST", "localhost:4443")
	for _, host := range []string{"", "https://emulator.example"} {
		cfg := Config{Bucket: "skills", DownloadDir: t.TempDir(), EmulatorHost: host, CredentialsFile: "identity.json"}
		if _, err := NewClient(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "emulator mode") {
			t.Fatalf("expected explicit credentials to reject emulator mode, got %v", err)
		}
	}
}

func TestInvalidEmulatorConfigurationFailsAtStartup(t *testing.T) {
	t.Setenv("STORAGE_EMULATOR_HOST", "ftp://localhost")
	for _, host := range []string{"", "http://localhost:bad"} {
		_, err := NewClient(t.Context(), Config{Bucket: "skills", DownloadDir: t.TempDir(), EmulatorHost: host})
		if err == nil || !strings.Contains(err.Error(), "invalid object storage endpoint") {
			t.Fatalf("expected invalid emulator endpoint to fail at startup, got %v", err)
		}
	}
}
