package credential

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/internal/strictjson"
)

const bMatrixSchema = "spruce.intgenisis-b-matrix"

// BMatrixArtifact is the canonical coefficient representation of the public
// BB-tran matrix used by the credential relation.
type BMatrixArtifact struct {
	Schema     string     `json:"schema"`
	TargetDim  int        `json:"target_dim"`
	X0Len      int        `json:"x0_len"`
	RingDegree int        `json:"ring_degree"`
	RowOrder   []string   `json:"row_order"`
	B          [][]uint64 `json:"B"`
}

// LoadBMatrixArtifact strictly decodes and validates one BB-tran matrix.
func LoadBMatrixArtifact(path string) (BMatrixArtifact, error) {
	var artifact BMatrixArtifact
	raw, err := artifactio.ReadRegularFile(path, 64<<20)
	if err != nil {
		return artifact, err
	}
	if err := strictjson.Decode(raw, &artifact); err != nil {
		return artifact, fmt.Errorf("decode B matrix: %w", err)
	}
	if err := validateBMatrixArtifact(artifact); err != nil {
		return artifact, err
	}
	return artifact, nil
}

func validateBMatrixArtifact(artifact BMatrixArtifact) error {
	if artifact.Schema != bMatrixSchema {
		return artifactSchemaError("B-matrix", artifact.Schema, bMatrixSchema)
	}
	if len(artifact.B) == 0 || len(artifact.B[0]) == 0 {
		return fmt.Errorf("empty B matrix")
	}
	rowLen := len(artifact.B[0])
	for index := range artifact.B {
		if len(artifact.B[index]) != rowLen {
			return fmt.Errorf("b[%d] has length %d, want %d", index, len(artifact.B[index]), rowLen)
		}
	}
	if artifact.RingDegree != rowLen {
		return fmt.Errorf("b ring_degree=%d does not match coefficient length=%d", artifact.RingDegree, rowLen)
	}
	if artifact.TargetDim != 1 {
		return fmt.Errorf("unsupported target_dim=%d want 1", artifact.TargetDim)
	}
	if artifact.X0Len <= 0 || len(artifact.B) != 3+artifact.X0Len {
		return fmt.Errorf("b has %d rows for x0_len=%d", len(artifact.B), artifact.X0Len)
	}
	wantOrder := []string{"B0", "B1"}
	for index := 0; index < artifact.X0Len; index++ {
		wantOrder = append(wantOrder, fmt.Sprintf("B2[%d]", index))
	}
	wantOrder = append(wantOrder, "B3")
	if len(artifact.RowOrder) != len(wantOrder) {
		return fmt.Errorf("b row_order entries=%d want %d", len(artifact.RowOrder), len(wantOrder))
	}
	for index := range wantOrder {
		if artifact.RowOrder[index] != wantOrder[index] {
			return fmt.Errorf("b row_order[%d]=%q want %q", index, artifact.RowOrder[index], wantOrder[index])
		}
	}
	return nil
}

// ValidateBMatrixCanonical checks that every coefficient is canonical for q.
func ValidateBMatrixCanonical(coefficients [][]uint64, modulus uint64) error {
	if modulus <= 1 {
		return fmt.Errorf("invalid B-matrix modulus %d", modulus)
	}
	for row := range coefficients {
		for column, coefficient := range coefficients[row] {
			if coefficient >= modulus {
				return fmt.Errorf("b[%d][%d]=%d is not canonical modulo %d", row, column, coefficient, modulus)
			}
		}
	}
	return nil
}

// BMatrixSemanticDigest returns the canonical semantic binding for one
// validated BB-tran matrix. The artifact path and its JSON serialization are
// deliberately absent: only the matrix geometry, row
// labels, modulus, and canonical coefficients are bound.
func BMatrixSemanticDigest(artifact BMatrixArtifact, modulus uint64) (string, error) {
	if err := validateBMatrixArtifact(artifact); err != nil {
		return "", err
	}
	if err := ValidateBMatrixCanonical(artifact.B, modulus); err != nil {
		return "", err
	}
	frame, err := protocolid.SemanticFrame(protocolid.SemanticBMatrix)
	if err != nil {
		return "", err
	}
	payload := append([]byte(nil), frame...)
	payload = appendBMatrixNamedField(payload, "schema", []byte(artifact.Schema))
	payload = appendBMatrixNamedUint64(payload, "modulus", modulus)
	payload = appendBMatrixNamedUint64(payload, "target_dim", uint64(artifact.TargetDim))
	payload = appendBMatrixNamedUint64(payload, "x0_len", uint64(artifact.X0Len))
	payload = appendBMatrixNamedUint64(payload, "ring_degree", uint64(artifact.RingDegree))
	payload = appendBMatrixNamedUint64(payload, "row_count", uint64(len(artifact.B)))
	for row := range artifact.B {
		payload = appendBMatrixNamedUint64(payload, "row_index", uint64(row))
		payload = appendBMatrixNamedField(payload, "row_label", []byte(artifact.RowOrder[row]))
		payload = appendBMatrixNamedUint64(payload, "coefficient_count", uint64(len(artifact.B[row])))
		for _, coefficient := range artifact.B[row] {
			payload = appendBMatrixNamedUint64(payload, "coefficient", coefficient)
		}
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func appendBMatrixNamedUint64(dst []byte, name string, value uint64) []byte {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	return appendBMatrixNamedField(dst, name, encoded[:])
}

func appendBMatrixNamedField(dst []byte, name string, value []byte) []byte {
	dst = appendBMatrixField(dst, []byte(name))
	return appendBMatrixField(dst, value)
}

func appendBMatrixField(dst, value []byte) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(value)))
	return append(dst, value...)
}

// BuildBMatrixArtifact validates matrix geometry and returns an independently
// owned canonical artifact value.
func BuildBMatrixArtifact(coefficients [][]uint64) (BMatrixArtifact, error) {
	if len(coefficients) < 4 || len(coefficients[0]) == 0 {
		return BMatrixArtifact{}, fmt.Errorf("b matrix requires at least four non-empty rows")
	}
	rowLen := len(coefficients[0])
	owned := make([][]uint64, len(coefficients))
	for index := range coefficients {
		if len(coefficients[index]) != rowLen {
			return BMatrixArtifact{}, fmt.Errorf("b[%d] has length %d, want %d", index, len(coefficients[index]), rowLen)
		}
		owned[index] = append([]uint64(nil), coefficients[index]...)
	}
	x0Len := len(coefficients) - 3
	rowOrder := []string{"B0", "B1"}
	for index := 0; index < x0Len; index++ {
		rowOrder = append(rowOrder, fmt.Sprintf("B2[%d]", index))
	}
	rowOrder = append(rowOrder, "B3")
	artifact := BMatrixArtifact{
		Schema:    bMatrixSchema,
		TargetDim: 1, X0Len: x0Len, RingDegree: rowLen, RowOrder: rowOrder, B: owned,
	}
	if err := validateBMatrixArtifact(artifact); err != nil {
		return BMatrixArtifact{}, err
	}
	return artifact, nil
}

// MarshalBMatrixArtifactValue returns the canonical JSON serialization of an
// already constructed artifact.
func MarshalBMatrixArtifactValue(artifact BMatrixArtifact) ([]byte, error) {
	if err := validateBMatrixArtifact(artifact); err != nil {
		return nil, err
	}
	return json.MarshalIndent(artifact, "", "  ")
}
