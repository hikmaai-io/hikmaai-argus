// ABOUTME: GCS client for downloading skill archives with checksum verification
// ABOUTME: Supports ADC authentication, emulator mode, and organization path validation

package gcs

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"cloud.google.com/go/storage"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"gocloud.dev/blob/s3blob"
	"google.golang.org/api/option"
)

// Config holds GCS client configuration.
type Config struct {
	Backend  string
	Endpoint string
	// Bucket is the GCS bucket name.
	Bucket string

	// ProjectID is the GCP project ID (optional for ADC).
	ProjectID string

	// CredentialsFile is the path to service account JSON (optional).
	// If empty, uses Application Default Credentials (ADC).
	CredentialsFile string

	// DownloadDir is the base directory for downloaded files.
	DownloadDir string

	// EmulatorHost is the GCS emulator host (e.g., "localhost:4443").
	// When set, the client uses HTTP directly instead of the Go SDK.
	// This works around googleapis/google-cloud-go#6139 where the SDK
	// uses path-style URLs that fake-gcs-server doesn't support.
	EmulatorHost string

	// MaxDownloadSize caps the number of bytes downloaded per object to
	// prevent disk-exhaustion DoS. <=0 uses DefaultMaxDownloadSize.
	MaxDownloadSize int64
}

// DefaultMaxDownloadSize bounds a single object download (500MB).
const DefaultMaxDownloadSize = 500 * 1024 * 1024

// Validate checks that required fields are set.
func (c *Config) Validate() error {
	if c.Bucket == "" {
		return errors.New("bucket is required")
	}
	if c.DownloadDir == "" {
		return errors.New("download directory is required")
	}
	return nil
}

// DownloadResult contains information about a downloaded file.
type DownloadResult struct {
	// LocalPath is the full path to the downloaded file.
	LocalPath string

	// Checksum is the SHA256 hash of the downloaded file.
	Checksum string

	// Size is the file size in bytes.
	Size int64
}

// Client wraps the GCS storage client.
type Client struct {
	openObject      func(context.Context, string) (io.ReadCloser, error)
	closeBucket     func() error
	scheme          string
	bucket          string
	downloadDir     string
	emulatorHost    string // Non-empty when using emulator mode
	maxDownloadSize int64
}

// NewClient creates a new GCS client.
// When STORAGE_EMULATOR_HOST is set or EmulatorHost is configured,
// the client uses HTTP directly to work around Go SDK limitations.
func NewClient(ctx context.Context, cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	c := &Client{bucket: cfg.Bucket, downloadDir: cfg.DownloadDir, maxDownloadSize: cfg.MaxDownloadSize, scheme: "gs"}
	backend := strings.ToLower(strings.TrimSpace(cfg.Backend))
	if backend == "s3" {
		ac, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, err
		}
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = os.Getenv("AWS_ENDPOINT_URL_S3")
		}
		if endpoint == "" {
			endpoint = os.Getenv("AWS_ENDPOINT_URL")
		}
		sdk := s3.NewFromConfig(ac, func(o *s3.Options) {
			if endpoint != "" {
				o.BaseEndpoint = &endpoint
				o.UsePathStyle = true
			}
		})
		b, err := s3blob.OpenBucket(ctx, sdk, cfg.Bucket, nil)
		if err != nil {
			return nil, err
		}
		c.scheme = "s3"
		c.openObject = func(ctx context.Context, key string) (io.ReadCloser, error) { return b.NewReader(ctx, key, nil) }
		c.closeBucket = b.Close
		return c, nil
	}
	if backend != "" && backend != "gcs" {
		return nil, fmt.Errorf("unknown skill storage backend %q", cfg.Backend)
	}
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = cfg.EmulatorHost
	}
	if endpoint == "" {
		endpoint = os.Getenv("STORAGE_EMULATOR_HOST")
	}
	if endpoint != "" {
		if !strings.Contains(endpoint, "://") {
			endpoint = "http://" + endpoint
		}
		c.emulatorHost = strings.TrimRight(endpoint, "/")
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		c.openObject = func(ctx context.Context, key string) (io.ReadCloser, error) {
			u := c.emulatorHost + "/storage/v1/b/" + url.PathEscape(c.bucket) + "/o/" + url.PathEscape(key) + "?alt=media"
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, err
			}
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				return nil, fmt.Errorf("read object: HTTP %d", resp.StatusCode)
			}
			return resp.Body, nil
		}
		return c, nil
	}
	var opts []option.ClientOption
	if cfg.CredentialsFile != "" {
		opts = append(opts, option.WithCredentialsFile(cfg.CredentialsFile))
	}
	sdk, err := storage.NewClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	c.openObject = func(ctx context.Context, key string) (io.ReadCloser, error) {
		return sdk.Bucket(cfg.Bucket).Object(key).NewReader(ctx)
	}
	c.closeBucket = sdk.Close
	return c, nil
}

// limitedCopy copies from src to dst, failing if the source exceeds the
// configured maxDownloadSize. Returns the number of bytes written.
func (c *Client) limitedCopy(dst io.Writer, src io.Reader) (int64, error) {
	limit := c.maxDownloadSize
	if limit <= 0 {
		limit = DefaultMaxDownloadSize
	}
	// +1 lets us detect when the source exceeds the cap.
	n, err := io.CopyN(dst, src, limit+1)
	if err == io.EOF {
		return n, nil
	}
	if err != nil {
		return n, err
	}
	return n, fmt.Errorf("download exceeds size limit (max %d bytes)", limit)
}

// Close closes the GCS client.
func (c *Client) Close() error {
	if c.closeBucket != nil {
		return c.closeBucket()
	}
	return nil
}

// IsEmulatorMode returns true if the client is configured for emulator mode.
func (c *Client) IsEmulatorMode() bool {
	return c.emulatorHost != ""
}

// Download downloads an object from the configured bucket to the local filesystem.
// The file is saved to DownloadDir/jobID/filename.
func (c *Client) Download(ctx context.Context, objectPath, jobID string) (*DownloadResult, error) {
	return c.download(ctx, objectPath, jobID, "")
}

func (c *Client) download(ctx context.Context, objectPath, jobID, expectedSHA256 string) (*DownloadResult, error) {
	if !validJobID(jobID) || !filepath.IsLocal(objectPath) || filepath.Clean(objectPath) != objectPath {
		return nil, errors.New("invalid archive or job path")
	}
	if expectedSHA256 != "" && !isValidSHA256Hex(expectedSHA256) {
		return nil, errors.New("invalid expected archive digest")
	}
	body, err := c.openObject(ctx, objectPath)
	if err != nil {
		return nil, fmt.Errorf("open skill archive: %w", err)
	}
	defer body.Close()
	dir := filepath.Join(c.downloadDir, jobID)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	// Publish only a complete, verified file. Concurrent retries never share a partial file.
	f, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	hash := sha256.New()
	n, err := c.limitedCopy(io.MultiWriter(f, hash), body)
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	checksum := hex.EncodeToString(hash.Sum(nil))
	if expectedSHA256 != "" && subtle.ConstantTimeCompare([]byte(checksum), []byte(expectedSHA256)) != 1 {
		return nil, fmt.Errorf("archive digest mismatch: got %s, expected %s", checksum, expectedSHA256)
	}
	dest := filepath.Join(dir, filepath.Base(objectPath))
	if err = os.Rename(f.Name(), dest); err != nil {
		return nil, err
	}
	return &DownloadResult{LocalPath: dest, Checksum: checksum, Size: n}, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validJobID(id string) bool { return filepath.IsLocal(id) && id != "." && filepath.Base(id) == id }

// DownloadFromURI downloads an object using a gs:// or s3:// URI.
func (c *Client) DownloadFromURI(ctx context.Context, uri, jobID string) (*DownloadResult, error) {
	return c.DownloadFromURIWithDigest(ctx, uri, jobID, "")
}

// DownloadFromURIWithDigest downloads an object using a gs:// or s3:// URI and,
// when expectedSHA256 is non-empty, verifies the SHA-256 digest before atomic publication.
func (c *Client) DownloadFromURIWithDigest(ctx context.Context, uri, jobID, expectedSHA256 string) (*DownloadResult, error) {
	scheme, bucket, objectPath, err := parseObjectURI(uri)
	if err == nil && scheme != c.scheme {
		return nil, errors.New("URI scheme does not match configured skill storage")
	}
	if err != nil {
		return nil, fmt.Errorf("parsing URI: %w", err)
	}

	// Verify bucket matches.
	if bucket != c.bucket {
		return nil, fmt.Errorf("bucket mismatch: URI has %q, client configured for %q", bucket, c.bucket)
	}

	return c.download(ctx, objectPath, jobID, expectedSHA256)
}

// ParseGCSURI parses a gs:// URI into bucket and object path.
func ParseGCSURI(uri string) (bucket, object string, err error) {
	if uri == "" {
		return "", "", errors.New("empty URI")
	}

	if !strings.HasPrefix(uri, "gs://") {
		return "", "", fmt.Errorf("invalid GCS URI: must start with gs://")
	}

	// Remove the gs:// prefix.
	path := strings.TrimPrefix(uri, "gs://")

	// Split into bucket and object.
	parts := strings.SplitN(path, "/", 2)
	if len(parts) == 0 || parts[0] == "" {
		return "", "", errors.New("invalid GCS URI: missing bucket")
	}

	bucket = parts[0]
	if len(parts) > 1 {
		object = parts[1]
	}

	return bucket, object, nil
}

func parseObjectURI(uri string) (scheme, bucket, key string, err error) {
	scheme, rest, ok := strings.Cut(uri, "://")
	if !ok || (scheme != "gs" && scheme != "s3") || strings.ContainsAny(rest, "?#%@\\") {
		return "", "", "", errors.New("invalid skill archive URI")
	}
	bucket, key, ok = strings.Cut(rest, "/")
	if !ok || bucket == "" || key == "" || !filepath.IsLocal(key) || filepath.Clean(key) != key {
		return "", "", "", errors.New("invalid skill archive key")
	}
	return scheme, bucket, key, nil
}

// ValidateOrganizationPath checks if the GCS URI belongs to the expected organization.
// Prevents path traversal attacks and cross-tenant access.
func ValidateOrganizationPath(uri, orgID string) bool {
	_, _, object, err := parseObjectURI(uri)
	if err != nil {
		return false
	}

	// Clean the path to prevent traversal.
	cleanPath := filepath.Clean(object)
	if cleanPath != object {
		return false // Path contains traversal sequences.
	}

	// Check if path starts with org ID.
	expectedPrefix := orgID + "/"
	return validJobID(orgID) && strings.HasPrefix(object, expectedPrefix)
}

// ComputeSHA256 computes the SHA256 hash of a file.
func ComputeSHA256(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("opening file: %w", err)
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("computing hash: %w", err)
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// VerifyChecksum verifies that a file matches the expected SHA256 checksum.
func VerifyChecksum(filePath, expected string) error {
	actual, err := ComputeSHA256(filePath)
	if err != nil {
		return err
	}

	if actual != expected {
		return fmt.Errorf("checksum mismatch: got %s, expected %s", actual, expected)
	}

	return nil
}

// CleanupJobDir removes the job-specific download directory.
func (c *Client) CleanupJobDir(jobID string) error {
	if !validJobID(jobID) {
		return errors.New("invalid job ID")
	}
	jobDir := filepath.Join(c.downloadDir, jobID)
	if err := os.RemoveAll(jobDir); err != nil {
		return fmt.Errorf("removing directory %s: %w", jobDir, err)
	}
	return nil
}
