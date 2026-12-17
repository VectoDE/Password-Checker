package storage

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFileStoreSaveListUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "passwords.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := store.Save("mail", "example-password-1"); err != nil {
		t.Fatalf("save: %v", err)
	}
	// Same label with different case updates instead of duplicating.
	if _, err := store.Save("Mail", "example-password-2"); err != nil {
		t.Fatalf("update: %v", err)
	}
	entries, err := store.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(entries) != 1 || entries[0].Password != "example-password-2" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	if _, err := store.Save("", "x"); err == nil {
		t.Fatalf("expected error for empty label")
	}
	if _, err := store.Save("x", ""); err == nil {
		t.Fatalf("expected error for empty password")
	}
}

func TestFileStoreTightensExistingPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions only")
	}
	dir := filepath.Join(t.TempDir(), "store")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "passwords.json")
	if err := os.WriteFile(path, []byte(`{"entries":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStore(path); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected file mode 0600, got %v (err %v)", info.Mode().Perm(), err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected dir mode 0700, got %v (err %v)", info.Mode().Perm(), err)
	}
}
