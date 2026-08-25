package results

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/strictjson"
)

func TestCheckedInPathRelativizedEvidenceValidates(t *testing.T) {
	repository := resultsRepository(t)
	validation, err := Validate(Request{
		Repository: repository,
		Evidence:   filepath.Join(repository, "evidence", "native-m5-pro"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if validation.ExternalEvidenceMode != "path-relativized-derivatives" || validation.ExternalMeasurementReports != 17 || validation.ExternalLifecycleReports != 119 {
		t.Fatalf("validation=%+v", validation)
	}
}

func TestPathRelativizedEvidenceRejectsManifestAndReportTampering(t *testing.T) {
	repository := resultsRepository(t)
	source := filepath.Join(repository, "evidence", "native-m5-pro")
	tests := []struct {
		name string
		edit func(*testing.T, string, *pathRelativizationManifest)
		want string
	}{
		{
			name: "transformed field omitted",
			edit: func(_ *testing.T, _ string, manifest *pathRelativizationManifest) {
				manifest.Transformation.JSONPointers = manifest.Transformation.JSONPointers[:16]
			},
			want: "exact 17 transformed fields",
		},
		{
			name: "original hash changed",
			edit: func(_ *testing.T, _ string, manifest *pathRelativizationManifest) {
				manifest.LifecycleReports[0].OriginalSHA256 = strings.Repeat("0", 64)
			},
			want: "does not match the timing supplement",
		},
		{
			name: "absolute path reintroduced",
			edit: func(t *testing.T, evidence string, manifest *pathRelativizationManifest) {
				mutateLifecycle(t, evidence, manifest, func(report *lifecycleReport) {
					report.Result.OutputDir = "/private/identifying/path"
				})
			},
			want: "result.output_dir",
		},
		{
			name: "numeric measurement changed",
			edit: func(t *testing.T, evidence string, manifest *pathRelativizationManifest) {
				mutateLifecycle(t, evidence, manifest, func(report *lifecycleReport) {
					report.Result.SetupMS++
				})
			},
			want: "lifecycle measurements mismatch",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			evidence := filepath.Join(t.TempDir(), "evidence")
			copyEvidenceTree(t, source, evidence)
			manifestPath := filepath.Join(evidence, pathRelativizationManifestName)
			raw, err := artifactio.ReadRegularFile(manifestPath, 4<<20)
			if err != nil {
				t.Fatal(err)
			}
			var manifest pathRelativizationManifest
			if err := strictjson.Decode(raw, &manifest); err != nil {
				t.Fatal(err)
			}
			test.edit(t, evidence, &manifest)
			if err := writeJSON(manifestPath, manifest); err != nil {
				t.Fatal(err)
			}
			_, err = Validate(Request{Repository: repository, Evidence: evidence})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func mutateLifecycle(t *testing.T, evidence string, manifest *pathRelativizationManifest, mutate func(*lifecycleReport)) {
	t.Helper()
	entry := &manifest.LifecycleReports[0]
	file := filepath.Join(evidence, filepath.FromSlash(entry.Path))
	_, report, err := readLifecycle(file)
	if err != nil {
		t.Fatal(err)
	}
	mutate(&report)
	if err := writeJSON(file, report); err != nil {
		t.Fatal(err)
	}
	raw, err := artifactio.ReadRegularFile(file, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	entry.PublishedSHA256 = digestBytes(raw)
}

func resultsRepository(t *testing.T) string {
	t.Helper()
	repository, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return repository
}

func copyEvidenceTree(t *testing.T, source, destination string) {
	t.Helper()
	err := filepath.WalkDir(source, func(file string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, file)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}
