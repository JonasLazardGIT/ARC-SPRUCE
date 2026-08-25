package workflow

import (
	"os"
	"path/filepath"
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

func TestWorkspaceUsesFixedProfileBoundLayout(t *testing.T) {
	profile, ok := credential.LookupProfile("bq96-32-size")
	if !ok {
		t.Fatal("missing retained profile")
	}
	root := filepath.Join(t.TempDir(), "review-workspace")
	paths, err := prepareWorkspace(profile, root)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(paths.Root) {
		t.Fatalf("workspace root is not absolute: %s", paths.Root)
	}
	root = paths.Root
	for _, path := range []string{
		paths.PublicParams, paths.CommitRequest, paths.NTRUPrivate,
		paths.HolderSecret, paths.VerifierKey, paths.LifecycleReport,
	} {
		if filepath.Clean(path) == root || filepath.Dir(path) == "." {
			t.Fatalf("artifact escaped fixed workspace layout: %s", path)
		}
	}
	for _, private := range []string{"issuer-private", "holder-private", "verifier-private"} {
		info, err := os.Stat(filepath.Join(root, private))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("private directory %s mode=%#o", private, info.Mode().Perm())
		}
	}
	other, _ := credential.LookupProfile("bq96-32-balanced")
	if _, err := prepareWorkspace(other, root); err == nil {
		t.Fatal("workspace accepted a different profile")
	}
}

func TestWorkspaceRejectsMissingRootAndSymlink(t *testing.T) {
	profile, _ := credential.LookupProfile("bq96-32-size")
	if _, err := prepareWorkspace(profile, ""); err == nil {
		t.Fatal("empty workspace accepted")
	}
	temporary := t.TempDir()
	realRoot := filepath.Join(temporary, "real")
	if err := os.Mkdir(realRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(temporary, "link")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareWorkspace(profile, link); err == nil {
		t.Fatal("symlink workspace accepted")
	}
	if _, err := prepareWorkspace(profile, filepath.Join(link, "child")); err == nil {
		t.Fatal("symlink workspace ancestor accepted")
	}
	if err := os.Mkdir(filepath.Join(realRoot, "existing"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareWorkspace(profile, filepath.Join(link, "existing")); err == nil {
		t.Fatal("existing workspace below symlink ancestor accepted")
	}
	regular := filepath.Join(temporary, "regular")
	if err := os.WriteFile(regular, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareWorkspace(profile, filepath.Join(regular, "child")); err == nil {
		t.Fatal("non-directory workspace ancestor accepted")
	}
}

func TestWorkspaceRepairsPrivateDirectoryModes(t *testing.T) {
	profile, _ := credential.LookupProfile("bq96-32-size")
	root := filepath.Join(t.TempDir(), "review-workspace")
	for _, path := range []string{
		root,
		filepath.Join(root, "issuer-private"),
		filepath.Join(root, "holder-private"),
		filepath.Join(root, "verifier-private"),
	} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	paths, err := prepareWorkspace(profile, root)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		paths.Root,
		filepath.Join(paths.Root, "issuer-private"),
		filepath.Join(paths.Root, "holder-private"),
		filepath.Join(paths.Root, "verifier-private"),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("private directory %s mode=%#o, want 0700", path, got)
		}
	}
}
