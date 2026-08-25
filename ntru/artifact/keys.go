package artifact

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/strictjson"
	"arc-spruce.invalid/artifact/ntru/keys"
)

// LoadPublicKey strictly reads and validates a public-key artifact.
func LoadPublicKey(path string) (*keys.PublicKey, error) {
	var public keys.PublicKey
	if err := readJSON(path, &public); err != nil {
		return nil, err
	}
	if err := keys.ValidatePublicKey(&public); err != nil {
		return nil, err
	}
	return &public, nil
}

// LoadPrivateKey strictly reads and validates a private-key artifact.
func LoadPrivateKey(path string) (*keys.PrivateKey, error) {
	var private keys.PrivateKey
	if err := readJSON(path, &private); err != nil {
		return nil, err
	}
	if err := keys.ValidatePrivateKey(&private); err != nil {
		return nil, err
	}
	return &private, nil
}

// MarshalSignature validates and serializes a signature artifact without
// publishing it, so a workflow can include it in a larger transaction.
func MarshalSignature(signature *keys.Signature) ([]byte, error) {
	if signature == nil {
		return nil, fmt.Errorf("nil NTRU signature")
	}
	if err := keys.ValidateSignature(signature); err != nil {
		return nil, err
	}
	return marshalJSON(signature)
}

// SaveSetup publishes retained NTRU parameters and their generated keypair as
// one create-only transaction.
func SaveSetup(ctx context.Context, paramsPath, publicPath, privatePath string, params SystemParams, public *keys.PublicKey, private *keys.PrivateKey) error {
	paramsJSON, err := marshalParams(params)
	if err != nil {
		return err
	}
	if public == nil || private == nil {
		return fmt.Errorf("nil NTRU key pair")
	}
	if err := keys.ValidatePublicKey(public); err != nil {
		return err
	}
	if err := keys.ValidatePrivateKey(private); err != nil {
		return err
	}
	wantQ := strconv.FormatUint(params.Q, 16)
	if public.ParamsDigest != params.ParamsDigest || public.N != params.N || public.Q != wantQ ||
		private.PublicKeyID != public.KeyID || private.ParamsDigest != params.ParamsDigest ||
		private.N != params.N || private.Q != wantQ {
		return fmt.Errorf("NTRU setup artifact bindings differ")
	}
	publicJSON, err := marshalJSON(public)
	if err != nil {
		return err
	}
	privateJSON, err := marshalJSON(private)
	if err != nil {
		return err
	}
	batch, err := artifactio.NewCreateBatch(ctx, []artifactio.File{
		{Path: paramsPath, Data: paramsJSON, Perm: 0o644},
		{Path: publicPath, Data: publicJSON, Perm: 0o644},
		{Path: privatePath, Data: privateJSON, Perm: 0o600},
	})
	if err != nil {
		return err
	}
	defer batch.Abort() //nolint:errcheck
	return batch.Commit()
}

func marshalJSON(value any) ([]byte, error) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return encoded.Bytes(), nil
}

func readJSON(path string, value any) error {
	data, err := artifactio.ReadRegularFile(path, 64<<20)
	if err != nil {
		return err
	}
	return strictjson.Decode(data, value)
}
