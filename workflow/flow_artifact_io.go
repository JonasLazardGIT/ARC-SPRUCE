package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/strictjson"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func loadBAsNTT(r *ring.Ring, public credential.PublicParams) ([]*ring.Poly, error) {
	path := public.BPath
	meta, err := credential.LoadBMatrixArtifact(path)
	if err != nil {
		return nil, fmt.Errorf("load B %s: %w", path, err)
	}
	if meta.TargetDim != public.NC {
		return nil, fmt.Errorf("b target_dim=%d want n_c=%d", meta.TargetDim, public.NC)
	}
	if meta.X0Len != public.EllX0 {
		return nil, fmt.Errorf("b x0_len=%d want ell_x0=%d", meta.X0Len, public.EllX0)
	}
	if meta.RingDegree != int(r.N) {
		return nil, fmt.Errorf("b ring_degree=%d want %d", meta.RingDegree, r.N)
	}
	if err := credential.ValidateBMatrixCanonical(meta.B, r.Modulus[0]); err != nil {
		return nil, fmt.Errorf("load B %s: %w", path, err)
	}
	digest, err := credential.BMatrixSemanticDigest(meta, r.Modulus[0])
	if err != nil {
		return nil, fmt.Errorf("digest B %s: %w", path, err)
	}
	if digest != public.HashMatrixDigest {
		return nil, fmt.Errorf("b semantic digest=%s does not match public parameters hash_matrix_digest=%s", digest, public.HashMatrixDigest)
	}
	coeffs := meta.B
	out := make([]*ring.Poly, len(coeffs))
	for i := range coeffs {
		if len(coeffs[i]) != int(r.N) {
			return nil, fmt.Errorf("b[%d] coefficient length=%d want ring_degree=%d", i, len(coeffs[i]), r.N)
		}
		p := r.NewPoly()
		copy(p.Coeffs[0], coeffs[i])
		r.NTT(p, p)
		out[i] = p
	}
	return out, nil
}

func validateInt64RowsExact(label string, rows [][]int64, ringDegree int) error {
	for i := range rows {
		if len(rows[i]) != ringDegree {
			return fmt.Errorf("%s[%d] coefficient length=%d want ring_degree=%d", label, i, len(rows[i]), ringDegree)
		}
	}
	return nil
}

func validateCenteredInt64RowsExact(label string, rows [][]int64, ringDegree int, modulus uint64) error {
	if modulus == 0 || modulus > math.MaxInt64 || modulus&1 == 0 {
		return fmt.Errorf("%s has unsupported modulus %d", label, modulus)
	}
	if err := validateInt64RowsExact(label, rows, ringDegree); err != nil {
		return err
	}
	half := int64(modulus / 2)
	for i := range rows {
		for j, coefficient := range rows[i] {
			if coefficient < -half || coefficient > half {
				return fmt.Errorf("%s[%d][%d]=%d is outside the canonical centered interval [-%d,%d]", label, i, j, coefficient, half, half)
			}
		}
	}
	return nil
}

func readJSONFile(path string, out any) error {
	data, err := artifactio.ReadRegularFile(path, 64<<20)
	if err != nil {
		return err
	}
	return strictjson.Decode(data, out)
}

func marshalJSONFile(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func writeJSONFile(path string, value any, perm os.FileMode) error {
	data, err := marshalJSONFile(value)
	if err != nil {
		return err
	}
	return artifactio.WriteFile(path, data, perm, artifactio.CreateOnly)
}

func publishJSONFiles(ctx context.Context, files []jsonOutput) error {
	artifacts := make([]artifactio.File, len(files))
	for i, file := range files {
		data, err := marshalJSONFile(file.Value)
		if err != nil {
			return fmt.Errorf("marshal %s: %w", file.Label, err)
		}
		artifacts[i] = artifactio.File{Path: file.Path, Data: data, Perm: file.Perm}
	}
	batch, err := artifactio.NewCreateBatch(ctx, artifacts)
	if err != nil {
		return err
	}
	defer batch.Abort() //nolint:errcheck
	return batch.Commit()
}

type jsonOutput struct {
	Label string
	Path  string
	Value any
	Perm  os.FileMode
}

func polyToInt64Local(p *ring.Poly, ringQ *ring.Ring) []int64 {
	out := make([]int64, ringQ.N)
	q := int64(ringQ.Modulus[0])
	half := q / 2
	for i, c := range p.Coeffs[0] {
		v := int64(c)
		if v > half {
			v -= q
		}
		out[i] = v
	}
	return out
}

func polyVecToInt64(r *ring.Ring, vec []*ring.Poly, ntt bool) [][]int64 {
	out := make([][]int64, len(vec))
	for i, p := range vec {
		cp := r.NewPoly()
		ring.Copy(p, cp)
		if ntt {
			r.InvNTT(cp, cp)
		}
		out[i] = polyToInt64Local(cp, r)
	}
	return out
}

func polyVecFromInt64(r *ring.Ring, rows [][]int64, ntt bool) []*ring.Poly {
	out := make([]*ring.Poly, len(rows))
	for i := range rows {
		out[i] = polyFromInt64(r, rows[i])
		if ntt {
			r.NTT(out[i], out[i])
		}
	}
	return out
}

func polyFromInt64(r *ring.Ring, coeffs []int64) *ring.Poly {
	p := r.NewPoly()
	q := int64(r.Modulus[0])
	for i := 0; i < len(coeffs) && i < r.N; i++ {
		v := coeffs[i] % q
		if v < 0 {
			v += q
		}
		p.Coeffs[0][i] = uint64(v)
	}
	return p
}

func polysFromInt64(r *ring.Ring, rows [][]int64) []*ring.Poly {
	out := make([]*ring.Poly, len(rows))
	for i := range rows {
		out[i] = polyFromInt64(r, rows[i])
	}
	return out
}

func polyRowsEqual(a, b [][]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !int64SliceEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

func int64SliceEqual(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
