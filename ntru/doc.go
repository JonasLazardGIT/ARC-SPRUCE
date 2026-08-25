// Package ntru implements the retained trapdoor, sampling, and signature
// routines used by the credential issuer. Production entropy comes from
// crypto/rand; tests and audited callers may inject an io.Reader. Persisted
// keys and signatures bind their semantic schemas and canonical digests.
package ntru
