package artifactio

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ErrInvalidSource reports a read source that is empty, unbounded, a symlink,
// not a regular file, or changed between inspection and opening.
var ErrInvalidSource = errors.New("invalid artifact source")

// ReadRegularFile reads at most maxBytes from a regular file. It rejects
// symlinks and verifies that the opened descriptor still names the entry that
// was inspected, avoiding an unbounded os.ReadFile after a path-type check.
func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	maxInt := int64(^uint(0) >> 1)
	if path == "" {
		return nil, fmt.Errorf("%w: empty path", ErrInvalidSource)
	}
	if maxBytes <= 0 || maxBytes >= maxInt {
		return nil, fmt.Errorf("%w: maximum byte count %d is outside [1,%d]", ErrInvalidSource, maxBytes, maxInt-1)
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(abs)
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, err
	}
	resolvedPath := filepath.Join(resolvedParent, filepath.Base(abs))
	fd, err := unix.Open(resolvedPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %q without following final symlink: %w", ErrInvalidSource, path, err)
	}
	file := os.NewFile(uintptr(fd), resolvedPath)
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidSource, path)
	}
	if opened.Size() < 0 || opened.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %q size %d exceeds %d bytes", ErrInvalidSource, path, opened.Size(), maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %q grew beyond %d bytes while being read", ErrInvalidSource, path, maxBytes)
	}
	recheckedParent, err := filepath.EvalSymlinks(parent)
	if err != nil || recheckedParent != resolvedParent {
		return nil, fmt.Errorf("%w: %q parent resolution changed while reading", ErrInvalidSource, path)
	}
	return data, nil
}
