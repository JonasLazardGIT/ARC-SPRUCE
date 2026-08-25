// Package commitment implements the ring-linear message commitment used by
// IntGenISIS issuance. It owns matrix construction, bounded randomness, shape
// validation, and evaluation of c = C_M*M + A_s*s + e; transcript and
// credential bindings are enforced by higher protocol layers.
package commitment
