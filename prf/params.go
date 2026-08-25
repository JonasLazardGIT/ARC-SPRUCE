package prf

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
)

// Params holds all public parameters for the PRF permutation.
// Matrices and round constants are stored in coefficient form (mod q).
type Params struct {
	Q             uint64     // field modulus
	D             uint64     // S-box exponent
	LenKey        int        // key length (lenkey)
	LenNonce      int        // trailing-state width (historical parameter-file name lennonce)
	LenTag        int        // tag length (lentag)
	RF            int        // number of external rounds (must be even)
	RP            int        // number of internal rounds
	SecPermBits   float64    `json:"sec_perm_bits,omitempty"`
	SecTruncBound float64    `json:"sec_trunc_bound,omitempty"`
	ME            [][]uint64 // external round MDS matrix (t x t)
	MI            [][]uint64 // internal round MDS matrix (t x t)
	CExt          [][]uint64 // external round constants [RF][t]
	CInt          []uint64   // internal round constants [RP]
}

// T returns the state width (lenkey + lennonce).
func (p *Params) T() int {
	return p.LenKey + p.LenNonce
}

// Validate performs basic consistency checks on the parameter set.
func (p *Params) Validate() error {
	if p == nil {
		return fmt.Errorf("nil params")
	}
	if p.Q == 0 {
		return fmt.Errorf("q must be >0")
	}
	if p.D < 3 {
		return fmt.Errorf("d must be >=3")
	}
	if p.LenKey <= 0 || p.LenNonce <= 0 || p.LenTag <= 0 {
		return fmt.Errorf("lenkey/lennonce/lentag must be >0")
	}
	if p.LenTag > p.T() {
		return fmt.Errorf("lentag (%d) exceeds t (%d)", p.LenTag, p.T())
	}
	if math.IsNaN(p.SecPermBits) || math.IsInf(p.SecPermBits, 0) || p.SecPermBits < 0 {
		return fmt.Errorf("invalid permutation-security estimate %v", p.SecPermBits)
	}
	if math.IsNaN(p.SecTruncBound) || math.IsInf(p.SecTruncBound, 0) || p.SecTruncBound < 0 {
		return fmt.Errorf("invalid truncation-security bound %v", p.SecTruncBound)
	}
	// A positive bound records lambda/log2(q) for the reviewed truncated
	// permutation family. Keep strictly more hidden state elements than that
	// bound. This is a parameter-family consistency check, not a claim that
	// truncation alone proves PRF pseudorandomness.
	if p.SecTruncBound > 0 && float64(p.T()-p.LenTag) <= p.SecTruncBound {
		return fmt.Errorf("truncation bound violated: hidden lanes=%d must exceed %.12g", p.T()-p.LenTag, p.SecTruncBound)
	}
	if p.RF <= 0 || p.RF%2 != 0 {
		return fmt.Errorf("RF must be even and >0")
	}
	if p.RP <= 0 {
		return fmt.Errorf("RP must be >0")
	}
	if err := checkMatrix(p.ME, p.T()); err != nil {
		return fmt.Errorf("ME: %w", err)
	}
	if err := checkMatrix(p.MI, p.T()); err != nil {
		return fmt.Errorf("MI: %w", err)
	}
	if len(p.CExt) != p.RF {
		return fmt.Errorf("CExt rows=%d want RF=%d", len(p.CExt), p.RF)
	}
	for i, row := range p.CExt {
		if len(row) != p.T() {
			return fmt.Errorf("CExt[%d] len=%d want %d", i, len(row), p.T())
		}
	}
	if len(p.CInt) != p.RP {
		return fmt.Errorf("CInt len=%d want RP=%d", len(p.CInt), p.RP)
	}
	return nil
}

func checkMatrix(m [][]uint64, t int) error {
	if len(m) != t {
		return fmt.Errorf("rows=%d want %d", len(m), t)
	}
	for i := range m {
		if len(m[i]) != t {
			return fmt.Errorf("row %d len=%d want %d", i, len(m[i]), t)
		}
	}
	return nil
}

func loadParams(r io.Reader) (*Params, error) {
	dec := json.NewDecoder(r)
	var p Params
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode params: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}
