package keys

// PublicKey represents an NTRU public key persisted to JSON.
type PublicKey struct {
	Schema       string  `json:"schema"`
	ParamsDigest string  `json:"params_digest"`
	KeyID        string  `json:"key_id"`
	N            int     `json:"N"`
	Q            string  `json:"Q"`
	HCoeffs      []int64 `json:"h_coeffs"`
}
