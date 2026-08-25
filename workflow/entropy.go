package workflow

import (
	"bufio"
	cryptorand "crypto/rand"
	"fmt"
	"io"
	"strings"
)

// entropySource supplies independent readers for protocol-local randomness.
// It is deliberately internal: production callers cannot request deterministic
// entropy through the CLI or public workflow API.
type entropySource interface {
	Reader(purpose string) (io.Reader, error)
}

type secureEntropySource struct{}

func (secureEntropySource) Reader(purpose string) (io.Reader, error) {
	if strings.TrimSpace(purpose) == "" {
		return nil, fmt.Errorf("entropy purpose is empty")
	}
	return bufio.NewReaderSize(cryptorand.Reader, 64*1024), nil
}

func resolveEntropySource(source entropySource) entropySource {
	if source == nil {
		return secureEntropySource{}
	}
	return source
}

func entropyReader(source entropySource, purpose string) (io.Reader, error) {
	reader, err := resolveEntropySource(source).Reader(purpose)
	if err != nil {
		return nil, fmt.Errorf("prepare entropy for %s: %w", purpose, err)
	}
	if reader == nil {
		return nil, fmt.Errorf("prepare entropy for %s: source returned a nil reader", purpose)
	}
	return reader, nil
}
