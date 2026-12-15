package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSaveLoadAndDeleteCredentials(t *testing.T) {
	tmpDir := t.TempDir()
	credsPath := filepath.Join(tmpDir, "nested", "credentials.json")

	want := &Credentials{
		APIBaseURL:   "https://api.cachesail.com",
		AccessToken:  "jwt.access.token",
		RefreshToken: "refresh.token.secret",
		ExpiresAt:    time.Now().UTC().Add(15 * time.Minute).Truncate(time.Second),
		UserEmail:    "owner@cachesail.com",
		UserUUID:     "11111111-1111-4111-8111-111111111111",
		ActiveOrg: OrgRef{
			UUID: "22222222-2222-4222-8222-222222222222",
			Slug: "realask",
			Name: "Realask",
			Role: "owner",
		},
	}

	if err := SaveCredentials(credsPath, want); err != nil {
		t.Fatalf("SaveCredentials failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(credsPath)
		if err != nil {
			t.Fatalf("Stat failed: %v", err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("expected file mode 0600, got %o", mode)
		}
	}

	got, err := LoadCredentials(credsPath)
	if err != nil {
		t.Fatalf("LoadCredentials failed: %v", err)
	}
	if got.RefreshToken != want.RefreshToken || got.ActiveOrg.Slug != "realask" || got.UserEmail != "owner@cachesail.com" {
		t.Fatalf("loaded credentials mismatch: got=%+v want=%+v", got, want)
	}

	if err := DeleteCredentials(credsPath); err != nil {
		t.Fatalf("DeleteCredentials failed: %v", err)
	}
	if _, err := LoadCredentials(credsPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist after delete, got %v", err)
	}
}
