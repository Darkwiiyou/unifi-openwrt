package device

import (
	"os"
	"path/filepath"
	"testing"
)

// A failed write leaves the old file whole and no temporary file behind
// that a later run would take for settings.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system_cfg.txt")
	if err := writeFileAtomic(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("new settings"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "new settings" {
		t.Fatalf("content %q", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	// The temporary name is taken by a directory: The write fails.
	if err := os.Mkdir(path+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("x"), 0o600); err == nil {
		t.Fatal("write over a directory succeeded")
	}
	got, _ = os.ReadFile(path)
	if string(got) != "new settings" {
		t.Fatalf("old file changed to %q", got)
	}
	os.Remove(path + ".tmp")
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("%d files left", len(ents))
	}
}
