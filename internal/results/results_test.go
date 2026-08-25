package results

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckedInAcceptedResultsReproduceExactly(t *testing.T) {
	repository, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	result, err := Validate(Request{Repository: repository})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "verified" || result.Profiles != 17 || result.Runs != 119 || !result.ResultsMarkdownReproduced ||
		result.ResultsMarkdown != "results.md" || result.TimingBoundarySupplement != "verified" || result.ExternalEvidenceChecked {
		t.Fatalf("validation=%+v", result)
	}
}

func TestTimingSupplementMustReproduceLegacyShowingBoundary(t *testing.T) {
	repository, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	temporary := t.TempDir()
	if err := os.Mkdir(filepath.Join(temporary, "results"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{"results/accepted.json", "results/accepted-timing-boundaries.json", "results.md"} {
		data, err := os.ReadFile(filepath.Join(repository, filepath.FromSlash(relative)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(temporary, filepath.FromSlash(relative)), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	supplementPath := filepath.Join(temporary, "results", "accepted-timing-boundaries.json")
	raw, err := os.ReadFile(supplementPath)
	if err != nil {
		t.Fatal(err)
	}
	var supplement timingSupplement
	if err := json.Unmarshal(raw, &supplement); err != nil {
		t.Fatal(err)
	}
	for index := range supplement.Profiles[0].Runs {
		supplement.Profiles[0].Runs[index].ShowingPreparationMS += 10
	}
	if err := writeJSON(supplementPath, supplement); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(Request{Repository: temporary}); err == nil || !strings.Contains(err.Error(), "legacy combined showing boundary") {
		t.Fatalf("timing-boundary drift error=%v", err)
	}
}

func TestTimingSupplementRequiresShowingVerificationCore(t *testing.T) {
	repository, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	temporary := t.TempDir()
	if err := os.Mkdir(filepath.Join(temporary, "results"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{"results/accepted.json", "results/accepted-timing-boundaries.json", "results.md"} {
		data, err := os.ReadFile(filepath.Join(repository, filepath.FromSlash(relative)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(temporary, filepath.FromSlash(relative)), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	supplementPath := filepath.Join(temporary, "results", "accepted-timing-boundaries.json")
	raw, err := os.ReadFile(supplementPath)
	if err != nil {
		t.Fatal(err)
	}
	var supplement timingSupplement
	if err := json.Unmarshal(raw, &supplement); err != nil {
		t.Fatal(err)
	}
	supplement.Profiles[0].Runs[0].ShowingVerificationCoreMS = 0
	if err := writeJSON(supplementPath, supplement); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(Request{Repository: temporary}); err == nil || !strings.Contains(err.Error(), "timing supplement bq96-32-size run 1 is invalid") {
		t.Fatalf("showing verification core error=%v", err)
	}
}
