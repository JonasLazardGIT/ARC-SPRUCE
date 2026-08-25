// Package artifactio provides durable, atomic writes for serialized artifacts.
// It deliberately operates on final byte slices so artifact-owning packages
// retain complete control over their canonical encodings.
package artifactio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// WriteMode controls whether an artifact may replace an existing regular file.
type WriteMode uint8

const (
	// CreateOnly atomically creates a new artifact and fails if the path exists.
	CreateOnly WriteMode = iota
	// Replace atomically replaces an existing regular file or creates a new one.
	Replace
)

// ErrExists reports that a CreateOnly destination already exists.
var ErrExists = errors.New("artifact already exists")

// ErrInvalidTarget reports an invalid path, permission, mode, or destination.
var ErrInvalidTarget = errors.New("invalid artifact target")

// ErrDurability reports that the complete artifact was committed, but the
// containing directory could not be synchronized. Callers must not retry a
// CreateOnly write blindly when this error is returned.
var ErrDurability = errors.New("artifact committed but durability is uncertain")

// ErrCancelled reports that cancellation was observed before publication.
var ErrCancelled = errors.New("artifact write cancelled")

// WriteFile writes data through a same-directory temporary file. On success,
// readers observe the complete new artifact and never a partially written one.
func WriteFile(path string, data []byte, perm fs.FileMode, mode WriteMode) error {
	return WriteFileContext(context.Background(), path, data, perm, mode)
}

// WriteFileContext is WriteFile with cancellation checks before staging and
// immediately before publication. Once publication begins it is completed so
// callers never observe a cancellation result for a partially committed file.
func WriteFileContext(ctx context.Context, path string, data []byte, perm fs.FileMode, mode WriteMode) error {
	if err := contextFailure(ctx); err != nil {
		return err
	}
	if path == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidTarget)
	}
	if perm == 0 || perm&^fs.ModePerm != 0 {
		return fmt.Errorf("%w: permission %v must contain only nonzero permission bits", ErrInvalidTarget, perm)
	}
	if mode != CreateOnly && mode != Replace {
		return fmt.Errorf("%w: unsupported write mode %d", ErrInvalidTarget, mode)
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)
	if base == "." || base == string(filepath.Separator) {
		return fmt.Errorf("%w: path %q does not name a file", ErrInvalidTarget, path)
	}
	dirPerm := fs.FileMode(0o755)
	if perm&0o077 == 0 {
		dirPerm = 0o700
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create artifact directory %q: %w", dir, err)
	}
	if mode == Replace {
		if err := validateReplaceTarget(path); err != nil {
			return err
		}
	}

	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary artifact for %q: %w", path, err)
	}
	tmpPath := tmp.Name()
	closed := false
	committed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if !committed || mode == CreateOnly {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("set temporary artifact permissions for %q: %w", path, err)
	}
	if err := writeAll(tmp, data); err != nil {
		return fmt.Errorf("write temporary artifact for %q: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temporary artifact for %q: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		closed = true
		return fmt.Errorf("close temporary artifact for %q: %w", path, err)
	}
	closed = true
	if err := contextFailure(ctx); err != nil {
		return err
	}

	switch mode {
	case CreateOnly:
		// Linking publishes the already-synchronized inode and atomically fails
		// when any destination entry exists. Removing the temporary name then
		// leaves the destination as the inode's sole link.
		if err := os.Link(tmpPath, path); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("%w: %s", ErrExists, path)
			}
			return fmt.Errorf("commit new artifact %q: %w", path, err)
		}
		committed = true
		if err := os.Remove(tmpPath); err != nil {
			return fmt.Errorf("%w: remove temporary link for %q: %v", ErrDurability, path, err)
		}
	case Replace:
		// Recheck immediately before rename so ordinary non-regular targets are
		// rejected even when they appeared while the temporary file was built.
		if err := validateReplaceTarget(path); err != nil {
			return err
		}
		if err := os.Rename(tmpPath, path); err != nil {
			return fmt.Errorf("replace artifact %q: %w", path, err)
		}
		committed = true
	}

	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("%w: sync directory for %q: %v", ErrDurability, path, err)
	}
	return nil
}

func contextFailure(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrCancelled)
	}
	select {
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrCancelled, ctx.Err())
	default:
		return nil
	}
}

func validateReplaceTarget(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect replacement target %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: replacement target %q is not a regular file", ErrInvalidTarget, path)
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
