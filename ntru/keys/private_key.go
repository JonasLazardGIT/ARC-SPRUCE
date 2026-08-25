package keys

// PrivateKey represents an NTRU private key persisted to JSON.
type PrivateKey struct {
	Schema       string  `json:"schema"`
	ParamsDigest string  `json:"params_digest"`
	PublicKeyID  string  `json:"public_key_id"`
	N            int     `json:"N"`
	Q            string  `json:"Q"`
	F            []int64 `json:"F"`
	G            []int64 `json:"G"`
	Fsmall       []int64 `json:"f"`
	Gsmall       []int64 `json:"g"`
}
