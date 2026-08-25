package paperinfo

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTrackedSnapshotHasNoAuthorPaths(t *testing.T) {
	root := repositoryRoot(t)
	files := trackedFiles(t, root)
	forbidden := [][]byte{
		[]byte(strings.Join([]string{"github.com", "Jonas" + "LazardGIT", "Spruce_ARC"}, "/")),
		[]byte("/" + "Users/" + "jolaz"),
		[]byte("/" + "Users/"),
		[]byte("/" + "home/"),
		[]byte("Jonas" + " Lazard"),
		[]byte("Jonas" + "Lazard"),
		[]byte("Spruce-LaZeR-M5-" + "Comparison"),
		{0x1b, '['},
	}
	for _, relative := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relative)))
		if err != nil {
			t.Fatalf("read %s: %v", relative, err)
		}
		for _, pattern := range forbidden {
			if bytes.Contains(data, pattern) {
				t.Fatalf("tracked snapshot contains identifying value in %s", relative)
			}
		}
	}
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func trackedFiles(t *testing.T, root string) []string {
	t.Helper()
	command := exec.Command("git", "ls-files", "-co", "--exclude-standard", "-z")
	command.Dir = root
	if output, err := command.Output(); err == nil {
		parts := bytes.Split(output, []byte{0})
		files := make([]string, 0, len(parts))
		for _, part := range parts {
			if len(part) != 0 {
				files = append(files, string(part))
			}
		}
		return files
	}

	var files []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "bin", "tmp", "workspace", "workspaces":
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(relative))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
