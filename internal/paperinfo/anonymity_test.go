package paperinfo

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestTrackedSnapshotHasNoIdentityLeaks(t *testing.T) {
	root := repositoryRoot(t)
	files := trackedFiles(t, root)
	forbidden := []struct {
		name    string
		pattern []byte
	}{
		{name: "macOS home path", pattern: []byte(strings.Join([]string{"/", "Users", "/"}, ""))},
		{name: "Unix home path", pattern: []byte(strings.Join([]string{"/", "home", "/"}, ""))},
		{name: "Windows home path", pattern: []byte(strings.Join([]string{"C:", `\`, "Users", `\`}, ""))},
		{name: "terminal escape sequence", pattern: []byte{0x1b, '['}},
	}
	emailAddress := regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)
	projectRepositoryURL := regexp.MustCompile(`(?i)github\.com/[a-z0-9_.\-]+/[a-z0-9_.\-]*(?:arc[-_]?spruce|spruce[-_]?arc)[a-z0-9_.\-]*`)

	for _, relative := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relative)))
		if err != nil {
			t.Fatalf("read %s: %v", relative, err)
		}
		candidates := [][]byte{[]byte(relative), data}
		for _, candidate := range candidates {
			for _, rule := range forbidden {
				if bytes.Contains(candidate, rule.pattern) {
					t.Fatalf("tracked snapshot contains %s in %s", rule.name, relative)
				}
			}
			if emailAddress.Find(candidate) != nil {
				t.Fatalf("tracked snapshot contains an email address in %s", relative)
			}
			if projectRepositoryURL.Find(candidate) != nil {
				t.Fatalf("tracked snapshot contains a non-anonymous project repository URL in %s", relative)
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
