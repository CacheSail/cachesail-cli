package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultAPIBaseURL targets the production CacheSail Control Plane.
const DefaultAPIBaseURL = "https://api.cachesail.com"

// Credentials stores the authenticated CLI session on disk with mode 0600.
type Credentials struct {
	APIBaseURL   string    `json:"apiBaseUrl"`
	AccessToken  string    `json:"accessToken"`
	RefreshToken string    `json:"refreshToken"`
	ExpiresAt    time.Time `json:"expiresAt"`
	UserEmail    string    `json:"userEmail"`
	UserUUID     string    `json:"userUuid"`
	ActiveOrg    OrgRef    `json:"activeOrg"`
}

// OrgRef captures the currently active organisation for CLI commands.
type OrgRef struct {
	UUID string `json:"uuid"`
	Slug string `json:"slug"`
	Name string `json:"name"`
	Role string `json:"role,omitempty"`
}

// ResolveAPIBaseURL returns an explicit flag value, CACHESAIL_API_URL, stored API URL, or DefaultAPIBaseURL.
func ResolveAPIBaseURL(flagValue string, stored *Credentials) string {
	if clean := strings.TrimSpace(flagValue); clean != "" {
		return strings.TrimRight(clean, "/")
	}
	if envURL := strings.TrimSpace(os.Getenv("CACHESAIL_API_URL")); envURL != "" {
		return strings.TrimRight(envURL, "/")
	}
	if stored != nil && strings.TrimSpace(stored.APIBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(stored.APIBaseURL), "/")
	}
	return DefaultAPIBaseURL
}

// DefaultCredentialsPath resolves ~/.cachesail/credentials.json (or $CACHESAIL_HOME/credentials.json).
func DefaultCredentialsPath() (string, error) {
	if customHome := strings.TrimSpace(os.Getenv("CACHESAIL_HOME")); customHome != "" {
		return filepath.Join(customHome, "credentials.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return filepath.Join(home, ".cachesail", "credentials.json"), nil
}

// LoadCredentials reads stored CLI credentials from disk, returning (nil, os.ErrNotExist) when missing.
func LoadCredentials(path string) (*Credentials, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var creds Credentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return nil, fmt.Errorf("parse credentials file %s: %w", path, err)
	}
	if strings.TrimSpace(creds.RefreshToken) == "" {
		return nil, errors.New("stored credentials are missing refresh token; run `cachesail login`")
	}
	return &creds, nil
}

// SaveCredentials atomically writes credentials to disk with directory mode 0700 and file mode 0600.
func SaveCredentials(path string, creds *Credentials) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create credentials directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("secure credentials directory permissions: %w", err)
	}

	encoded, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	encoded = append(encoded, '\n')

	tmpFile, err := os.CreateTemp(dir, ".credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary credentials file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temporary credentials file: %w", err)
	}
	if _, err := tmpFile.Write(encoded); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write credentials file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temporary credentials file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace credentials file: %w", err)
	}
	cleanupTmp = false
	return nil
}

// DeleteCredentials deletes the stored credentials file if present.
func DeleteCredentials(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
