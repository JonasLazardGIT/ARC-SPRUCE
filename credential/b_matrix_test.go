package credential

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestBMatrixArtifactRoundTrip(t *testing.T) {
	coefficients := [][]uint64{{0, 1}, {2, 3}, {4, 5}, {6, 7}}
	path := filepath.Join(t.TempDir(), "B.json")
	want, err := BuildBMatrixArtifact(coefficients)
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := MarshalBMatrixArtifactValue(want)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, wantBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	artifact, err := LoadBMatrixArtifact(path)
	if err != nil {
		t.Fatal(err)
	}
	if artifact.TargetDim != 1 || artifact.X0Len != 1 || artifact.RingDegree != 2 || !reflect.DeepEqual(artifact.B, coefficients) {
		t.Fatalf("unexpected B artifact: %+v", artifact)
	}
	if err := ValidateBMatrixCanonical(artifact.B, 11); err != nil {
		t.Fatal(err)
	}
	artifact.B[0][0] = 11
	if err := ValidateBMatrixCanonical(artifact.B, 11); err == nil {
		t.Fatal("accepted non-canonical B coefficient")
	}
}

func TestBMatrixArtifactRejectsWrongIdentityAndShape(t *testing.T) {
	path := filepath.Join(t.TempDir(), "B.json")
	if err := os.WriteFile(path, []byte(`{"schema":"wrong","target_dim":1,"x0_len":1,"ring_degree":2,"row_order":["B0","B1","B2[0]","B3"],"B":[[0,1],[2,3],[4,5],[6,7]]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBMatrixArtifact(path); err == nil {
		t.Fatal("accepted wrong B-matrix identity")
	}
	if _, err := BuildBMatrixArtifact([][]uint64{{}, {}, {}, {}}); err == nil {
		t.Fatal("accepted empty B-matrix rows")
	}
	unknown := []byte(`{"schema":"spruce.intgenisis-b-matrix","unknown_field":1,"target_dim":1,"x0_len":1,"ring_degree":2,"row_order":["B0","B1","B2[0]","B3"],"B":[[0,1],[2,3],[4,5],[6,7]]}`)
	if err := os.WriteFile(path, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBMatrixArtifact(path); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown B-matrix field error=%v", err)
	}
}

func TestBMatrixSemanticDigestBindsCanonicalContentNotJSON(t *testing.T) {
	coefficients := [][]uint64{{0, 1}, {2, 3}, {4, 5}, {6, 7}}
	artifact, err := BuildBMatrixArtifact(coefficients)
	if err != nil {
		t.Fatal(err)
	}
	want, err := BMatrixSemanticDigest(artifact, 11)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != 64 || want != strings.ToLower(want) {
		t.Fatalf("digest is not canonical lowercase SHA-256 hex: %q", want)
	}

	pretty, err := MarshalBMatrixArtifactValue(artifact)
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, pretty); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(pretty, &fields); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	for name, encoded := range map[string][]byte{"pretty": pretty, "compact": compact.Bytes(), "reordered": reordered} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "B.json")
			if err := os.WriteFile(path, encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadBMatrixArtifact(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := BMatrixSemanticDigest(loaded, 11)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatalf("JSON serialization changed semantic digest: got %s want %s", got, want)
			}
		})
	}

	coefficients[0][0] = 9
	unchanged, err := BMatrixSemanticDigest(artifact, 11)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged != want {
		t.Fatal("built artifact retained caller-owned coefficient storage")
	}
}

func TestBMatrixSemanticDigestBindsModulusGeometryOrderAndCoefficients(t *testing.T) {
	artifact, err := BuildBMatrixArtifact([][]uint64{{0, 1}, {2, 3}, {4, 5}, {6, 7}})
	if err != nil {
		t.Fatal(err)
	}
	base, err := BMatrixSemanticDigest(artifact, 11)
	if err != nil {
		t.Fatal(err)
	}

	coefficientMutation := artifact
	coefficientMutation.B = cloneUint64RowsForBMatrixTest(artifact.B)
	coefficientMutation.B[0][0] = 1
	coefficientDigest, err := BMatrixSemanticDigest(coefficientMutation, 11)
	if err != nil {
		t.Fatal(err)
	}
	if coefficientDigest == base {
		t.Fatal("coefficient mutation did not change B semantic digest")
	}

	modulusDigest, err := BMatrixSemanticDigest(artifact, 13)
	if err != nil {
		t.Fatal(err)
	}
	if modulusDigest == base {
		t.Fatal("modulus mutation did not change B semantic digest")
	}
	if _, err := BMatrixSemanticDigest(artifact, 1); err == nil {
		t.Fatal("accepted invalid B semantic modulus")
	}

	wider, err := BuildBMatrixArtifact([][]uint64{{0, 1}, {2, 3}, {4, 5}, {6, 7}, {8, 9}})
	if err != nil {
		t.Fatal(err)
	}
	widerDigest, err := BMatrixSemanticDigest(wider, 11)
	if err != nil {
		t.Fatal(err)
	}
	if widerDigest == base {
		t.Fatal("geometry mutation did not change B semantic digest")
	}

	badOrder := artifact
	badOrder.RowOrder = append([]string(nil), artifact.RowOrder...)
	badOrder.RowOrder[0], badOrder.RowOrder[1] = badOrder.RowOrder[1], badOrder.RowOrder[0]
	if _, err := BMatrixSemanticDigest(badOrder, 11); err == nil {
		t.Fatal("accepted non-canonical B row order")
	}

	badResidue := artifact
	badResidue.B = cloneUint64RowsForBMatrixTest(artifact.B)
	badResidue.B[0][0] = 11
	if _, err := BMatrixSemanticDigest(badResidue, 11); err == nil {
		t.Fatal("accepted non-canonical B residue")
	}
}

func cloneUint64RowsForBMatrixTest(input [][]uint64) [][]uint64 {
	out := make([][]uint64, len(input))
	for row := range input {
		out[row] = append([]uint64(nil), input[row]...)
	}
	return out
}
