package piop

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/protocolid"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// -----------------------------------------------------------------------------
//  field helpers (mod q)
// -----------------------------------------------------------------------------

func randUint64Mod(q uint64, random io.Reader) (uint64, error) {
	if q == 0 {
		return 0, errors.New("entropy sampler modulus must be positive")
	}
	var bound = ^uint64(0) - (^uint64(0) % q)
	random = proofEntropy(random)
	for {
		var buf [8]byte
		if _, err := io.ReadFull(random, buf[:]); err != nil {
			return 0, fmt.Errorf("read proof entropy: %w", err)
		}
		v := binary.LittleEndian.Uint64(buf[:])
		if v < bound {
			return v % q, nil
		}
	}
}

// modAddReduced returns (a+b) mod q for reduced inputs a,b < q.
func modAddReduced(a, b, q uint64) uint64 {
	s, c := bits.Add64(a, b, 0)
	if c == 1 || s >= q {
		s -= q
	}
	return s
}

// modSubReduced returns (a-b) mod q for reduced inputs a,b < q.
func modSubReduced(a, b, q uint64) uint64 {
	if a >= b {
		return a - b
	}
	return a + q - b
}

// modMulReduced returns (a*b) mod q for reduced inputs a,b < q.
func modMulReduced(a, b, q uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	_, rem := bits.Div64(hi, lo, q)
	return rem
}

// modAdd returns (a+b) mod q.
func modAdd(a, b, q uint64) uint64 {
	if a >= q {
		a %= q
	}
	if b >= q {
		b %= q
	}
	return modAddReduced(a, b, q)
}

// modSub returns (a-b) mod q.
func modSub(a, b, q uint64) uint64 {
	if a >= q {
		a %= q
	}
	if b >= q {
		b %= q
	}
	return modSubReduced(a, b, q)
}

// modMul returns (a*b) mod q.
func modMul(a, b, q uint64) uint64 {
	if a >= q {
		a %= q
	}
	if b >= q {
		b %= q
	}
	if q == proofBaseFieldModulus {
		return modMulProofFieldReduced(a, b)
	}
	return modMulReduced(a, b, q)
}

const (
	// The maintained proof uses this base field. Keeping
	// this specialization local to the q equality preserves the generic path for
	// tests and other internal field configurations.
	proofBaseFieldModulus    = uint64(1017857)
	proofBaseFieldReciprocal = uint64(18123119528292) // floor(2^64/q)
)

// modMulProofFieldReduced returns a*b mod q for canonical proof-field
// operands. Since a,b<q<2^20, v=a*b<2^40 and cannot overflow uint64. For
// reciprocal=floor(2^64/q), high(v*reciprocal) underestimates floor(v/q) by at
// most one, so the provisional remainder is in [0,2q) and one subtraction is
// sufficient. This removes the hardware division from the PIOP base-field hot
// path without changing any field value.
func modMulProofFieldReduced(a, b uint64) uint64 {
	v := a * b
	qhat, _ := bits.Mul64(v, proofBaseFieldReciprocal)
	rem := v - qhat*proofBaseFieldModulus
	if rem >= proofBaseFieldModulus {
		rem -= proofBaseFieldModulus
	}
	return rem
}

// modInv returns a^{‑1} mod q (q must be prime).
func modInv(a, q uint64) uint64 {
	return ring.ModExp(a, q-2, q) // Fermat since q is prime in all params used.
}

// -----------------------------------------------------------------------------
// Fiat-Shamir challenge expansion.
// -----------------------------------------------------------------------------

type fsRNG struct {
	shake *sha3.SHAKE

	// shakeBuf amortizes concrete SHAKE reads. Its size is a multiple of a
	// uint64 word and unread bytes are retained, so batching preserves the
	// exact fixed stream and every rejection-sampling decision.
	shakeBuf [4 << 10]byte
	shakeOff int
	shakeLen int
}

// kScalar encodes an element of K ≅ F^θ in φ^{-1}-coordinates.
type kScalar []uint64

// kPoly represents a polynomial in K[X] via limb-wise coefficient slices.
// Limbs[j][k] stores the j-th limb of the X^k coefficient. Degree tracks the
// highest non-zero coefficient index (bounded by the construction input).
type kPoly struct {
	Limbs  [][]uint64
	Degree int
}

// --- Helpers to assemble QK from MK and {Γ′_K, γ′_K} on top of F-polys ---
// addScaledFPolyToKPoly: dst += (Φ(gK) * F[X]) where F has coeffs in F_q.
// Multiplication by an F element scales every limb by that element.

// addShiftedScaledFPolyToKPoly adds (Φ(gK) * X^shift * F[X]) into dst.
// This is the coefficient-domain analogue of multiplying F by a low-degree
// K[X] polynomial whose coefficient at X^shift is gK.

// BuildQK constructs Q_i(X) = M_i(X) + Σ_t Γ′_{i,t}·Fpar_t(X) +
// Σ_u γ′_{i,u}·Fagg_u(X) in K[X].

func newFSRNGForBinding(binding protocolid.Binding, purpose protocolid.Purpose, material ...[]byte) (*fsRNG, error) {
	var round uint8
	switch purpose {
	case protocolid.PurposeGamma:
		round = 0
	case protocolid.PurposeParallelChallenge, protocolid.PurposeAggregateChallenge:
		round = 1
	case protocolid.PurposeEvaluationPoint, protocolid.PurposeEvaluationCoefficients:
		round = 2
	case protocolid.PurposeTailChallenge:
		round = 3
	default:
		return nil, fmt.Errorf("unsupported Fiat-Shamir expansion purpose %q", purpose)
	}
	if binding.HasRound {
		return nil, fmt.Errorf("Fiat-Shamir expansion purpose %q received a pre-bound round", purpose)
	}
	binding.Round, binding.HasRound = round, true
	domain, err := protocolid.Frame(protocolid.ComponentFiatShamir, purpose, binding)
	if err != nil {
		return nil, fmt.Errorf("Fiat-Shamir expansion domain: %w", err)
	}
	h := sha3.NewSHAKE256()
	_, _ = h.Write(appendFSLengthPrefixed(nil, domain))
	var count [8]byte
	binary.BigEndian.PutUint64(count[:], uint64(len(material)))
	_, _ = h.Write(count[:])
	for _, m := range material {
		_, _ = h.Write(appendFSLengthPrefixed(nil, m))
	}
	return &fsRNG{shake: h}, nil
}

func (r *fsRNG) nextU64() (uint64, error) {
	if r == nil || r.shake == nil {
		return 0, errors.New("nil Fiat-Shamir expansion RNG")
	}
	if r.shakeLen-r.shakeOff < 8 {
		if r.shakeOff != r.shakeLen {
			return 0, errors.New("partial buffered Fiat-Shamir SHAKE word")
		}
		if _, err := io.ReadFull(r.shake, r.shakeBuf[:]); err != nil {
			return 0, fmt.Errorf("read Fiat-Shamir SHAKE stream: %w", err)
		}
		r.shakeOff = 0
		r.shakeLen = len(r.shakeBuf)
	}
	end := r.shakeOff + 8
	value := binary.LittleEndian.Uint64(r.shakeBuf[r.shakeOff:end])
	r.shakeOff = end
	return value, nil
}

// uniformUint64From samples exactly from [0, modulus) using rejection. The
// low rejection interval has size 2^64 mod modulus, leaving a multiple of the
// modulus among accepted uint64 values.
func uniformUint64From(next func() (uint64, error), modulus uint64) (uint64, error) {
	if next == nil {
		return 0, errors.New("nil uniform-sampling source")
	}
	if modulus == 0 {
		return 0, errors.New("uniform-sampling modulus must be positive")
	}
	threshold := -modulus % modulus
	for {
		v, err := next()
		if err != nil {
			return 0, err
		}
		if v >= threshold {
			return v % modulus, nil
		}
	}
}

func (r *fsRNG) nextUniform(modulus uint64) (uint64, error) {
	return uniformUint64From(r.nextU64, modulus)
}

// nextMod uses the protocol's sole checked, unbiased field sampler.
func (r *fsRNG) nextMod(modulus uint64) (uint64, error) {
	if modulus == 0 {
		return 0, errors.New("Fiat-Shamir sampler modulus must be positive")
	}
	return r.nextUniform(modulus)
}

// Helpers to serialize inputs for Fiat-Shamir transcript binding.

func bytesU64Mat(M [][]uint64) []byte {
	total := 0
	for i := range M {
		total += len(M[i])
	}
	out := make([]byte, 8*total)
	off := 0
	for i := range M {
		for j := range M[i] {
			binary.LittleEndian.PutUint64(out[off:], M[i][j])
			off += 8
		}
	}
	return out
}

// sampleFSMatrix(rows × cols) with entries in F_q.
func sampleFSMatrix(rows, cols int, q uint64, rng *fsRNG) ([][]uint64, error) {
	if rows < 0 || cols < 0 {
		return nil, fmt.Errorf("invalid Fiat-Shamir matrix shape %dx%d", rows, cols)
	}
	M := make([][]uint64, rows)
	for i := 0; i < rows; i++ {
		M[i] = make([]uint64, cols)
		for j := 0; j < cols; j++ {
			value, err := rng.nextMod(q)
			if err != nil {
				return nil, fmt.Errorf("sample Fiat-Shamir matrix element [%d][%d]: %w", i, j, err)
			}
			M[i][j] = value
		}
	}
	return M, nil
}

// sampleFSPolyTensor samples a rows×cols tensor of polynomials in F[X] with
// coefficient support < nCoeffs. Each entry is a coefficient slice of length
// nCoeffs (degree ≤ nCoeffs-1).

// sampleFSMatrixK draws a rows×cols matrix of K elements using θ limbs per entry.
func sampleFSMatrixK(rows, cols, theta int, q uint64, rng *fsRNG) ([][]kScalar, error) {
	if rows < 0 || cols < 0 || theta <= 0 {
		return nil, fmt.Errorf("invalid Fiat-Shamir K-matrix shape %dx%dx%d", rows, cols, theta)
	}
	mat := make([][]kScalar, rows)
	for i := 0; i < rows; i++ {
		row := make([]kScalar, cols)
		for j := 0; j < cols; j++ {
			k := make(kScalar, theta)
			for t := 0; t < theta; t++ {
				value, err := rng.nextMod(q)
				if err != nil {
					return nil, fmt.Errorf("sample Fiat-Shamir K-matrix element [%d][%d][%d]: %w", i, j, t, err)
				}
				k[t] = value
			}
			row[j] = k
		}
		mat[i] = row
	}
	return mat, nil
}

// sampleFSPolyTensorK samples a rows×cols tensor of polynomials in K[X] with
// coefficient support < nCoeffs. Each coefficient is represented as θ limbs.
func sampleFSPolyTensorK(rows, cols, nCoeffs, theta int, q uint64, rng *fsRNG) ([][][]kScalar, error) {
	if rows < 0 || cols < 0 || nCoeffs <= 0 || theta <= 0 {
		return nil, fmt.Errorf("invalid Fiat-Shamir K-tensor shape %dx%dx%dx%d", rows, cols, nCoeffs, theta)
	}
	out := make([][][]kScalar, rows)
	for i := 0; i < rows; i++ {
		row := make([][]kScalar, cols)
		for j := 0; j < cols; j++ {
			poly := make([]kScalar, nCoeffs)
			for k := 0; k < nCoeffs; k++ {
				limbs := make(kScalar, theta)
				for t := 0; t < theta; t++ {
					value, err := rng.nextMod(q)
					if err != nil {
						return nil, fmt.Errorf("sample Fiat-Shamir K-tensor element [%d][%d][%d][%d]: %w", i, j, k, t, err)
					}
					limbs[t] = value
				}
				poly[k] = limbs
			}
			row[j] = poly
		}
		out[i] = row
	}
	return out, nil
}

func sampleFSVectorK(rows, cols, theta int, q uint64, rng *fsRNG) ([][]kScalar, error) {
	return sampleFSMatrixK(rows, cols, theta, q, rng)
}

func newZeroKPoly(theta int, coeffLen int) *kPoly {
	if coeffLen <= 0 {
		coeffLen = 1
	}
	limbs := make([][]uint64, theta)
	for j := range limbs {
		limbs[j] = make([]uint64, coeffLen)
	}
	return &kPoly{Limbs: limbs, Degree: -1}
}

func (kp *kPoly) setCoeffK(k int, aLimbs []uint64) {
	for j := range kp.Limbs {
		kp.Limbs[j][k] = aLimbs[j]
	}
	if k > kp.Degree {
		kp.Degree = k
	}
}

func splitKPolysToCoeffRows(polys []*kPoly, theta int, q uint64) [][]uint64 {
	if theta <= 0 || len(polys) == 0 {
		return nil
	}
	out := make([][]uint64, 0, len(polys)*theta)
	for _, kp := range polys {
		for coord := 0; coord < theta; coord++ {
			var row []uint64
			if kp != nil && coord < len(kp.Limbs) {
				row = trimCoeffsCopy(kp.Limbs[coord], q)
			}
			if len(row) == 0 {
				row = []uint64{0}
			}
			out = append(out, row)
		}
	}
	return out
}

func restoreKPolysFromSplitCoeffRows(rows [][]uint64, theta int, q uint64) []*kPoly {
	if theta <= 0 || len(rows) == 0 || len(rows)%theta != 0 {
		return nil
	}
	out := make([]*kPoly, len(rows)/theta)
	for i := range out {
		limbs := make([][]uint64, theta)
		maxDeg := -1
		for coord := 0; coord < theta; coord++ {
			src := rows[i*theta+coord]
			limbs[coord] = trimCoeffsCopy(src, q)
			if deg := maxDegreeFromCoeffs(limbs[coord]); deg > maxDeg {
				maxDeg = deg
			}
		}
		out[i] = &kPoly{Degree: maxDeg, Limbs: limbs}
	}
	return out
}

const stackKFieldTheta = 32

func localKFieldElem(K *kf.Field, stack *[stackKFieldTheta]uint64) kf.Elem {
	if K.Theta <= len(stack) {
		return kf.Elem{Limb: stack[:K.Theta]}
	}
	return kf.Elem{Limb: make([]uint64, K.Theta)}
}

func evalKPolyAtKInto(K *kf.Field, dst *kf.Elem, kp *kPoly, e kf.Elem) {
	ensureKElem(K, dst)
	clear(dst.Limb)
	if kp == nil {
		return
	}
	var coeffStack [stackKFieldTheta]uint64
	coeff := localKFieldElem(K, &coeffStack)
	for k := kp.Degree; k >= 0; k-- {
		K.MulInto(dst, *dst, e)
		setKPolyCoeff(K, &coeff, kp, k)
		K.AddInto(dst, *dst, coeff)
		if k == 0 {
			break
		}
	}
}

func evalKScalarPolyAtKInto(K *kf.Field, dst *kf.Elem, coeffs []kScalar, e kf.Elem) {
	ensureKElem(K, dst)
	clear(dst.Limb)
	var coeffStack [stackKFieldTheta]uint64
	coeff := localKFieldElem(K, &coeffStack)
	for i := len(coeffs) - 1; i >= 0; i-- {
		K.MulInto(dst, *dst, e)
		setKCoords(K, &coeff, coeffs[i])
		K.AddInto(dst, *dst, coeff)
		if i == 0 {
			break
		}
	}
}

func ensureKElem(K *kf.Field, dst *kf.Elem) {
	if len(dst.Limb) != K.Theta {
		dst.Limb = make([]uint64, K.Theta)
	}
}

func setKCoords(K *kf.Field, dst *kf.Elem, coords []uint64) {
	ensureKElem(K, dst)
	clear(dst.Limb)
	n := len(coords)
	if n > K.Theta {
		n = K.Theta
	}
	for i := 0; i < n; i++ {
		dst.Limb[i] = coords[i] % K.Q
	}
}

func setKPolyCoeff(K *kf.Field, dst *kf.Elem, kp *kPoly, degree int) {
	ensureKElem(K, dst)
	clear(dst.Limb)
	if kp == nil || degree < 0 {
		return
	}
	theta := K.Theta
	if theta > len(kp.Limbs) {
		theta = len(kp.Limbs)
	}
	for j := 0; j < theta; j++ {
		if degree < len(kp.Limbs[j]) {
			dst.Limb[j] = kp.Limbs[j][degree] % K.Q
		}
	}
}

// maskSamplerParams configures sampling of independent PACS masks M_i of degree
// ≤ maxDeg with the ΣΩ M_i(ω)=0 condition (in F or K depending on the caller).
