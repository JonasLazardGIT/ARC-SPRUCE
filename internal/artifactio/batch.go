package artifactio

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// File is one fully serialized artifact in a create-only batch.
type File struct {
	Path string
	Data []byte
	Perm fs.FileMode
}

type stagedFile struct {
	file     File
	temp     string
	identity fs.FileInfo
}

// Batch stages a set of create-only artifacts before publishing any of them.
// It provides operation atomicity under ordinary errors. Cross-directory
// publication cannot be crash-atomic, so callers should publish a receipt last
// when a durable completeness marker is required.
type Batch struct {
	mu        sync.Mutex
	ctx       context.Context
	staged    []stagedFile
	finished  bool
	committed bool
}

// NewCreateBatch validates, copies, writes, and synchronizes every temporary
// artifact. No destination path is created before Commit.
func NewCreateBatch(ctx context.Context, files []File) (*Batch, error) {
	if err := contextFailure(ctx); err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%w: empty artifact batch", ErrInvalidTarget)
	}

	owned := make([]File, len(files))
	seen := make(map[string]struct{}, len(files))
	for i, file := range files {
		if file.Path == "" || file.Perm == 0 || file.Perm&^fs.ModePerm != 0 {
			return nil, fmt.Errorf("%w: invalid batch file %d", ErrInvalidTarget, i)
		}
		absolute, err := filepath.Abs(file.Path)
		if err != nil {
			return nil, fmt.Errorf("resolve artifact path %q: %w", file.Path, err)
		}
		clean := filepath.Clean(absolute)
		if _, duplicate := seen[clean]; duplicate {
			return nil, fmt.Errorf("%w: duplicate batch path %q", ErrInvalidTarget, file.Path)
		}
		seen[clean] = struct{}{}
		owned[i] = File{Path: clean, Data: append([]byte(nil), file.Data...), Perm: file.Perm}
	}
	sort.Slice(owned, func(i, j int) bool { return owned[i].Path < owned[j].Path })

	batch := &Batch{ctx: ctx}
	for _, file := range owned {
		staged, err := stageCreateOnly(file)
		if err != nil {
			_ = batch.Abort()
			return nil, err
		}
		batch.staged = append(batch.staged, staged)
	}
	return batch, nil
}

func stageCreateOnly(file File) (stagedFile, error) {
	dir := filepath.Dir(file.Path)
	dirPerm := fs.FileMode(0o755)
	if file.Perm&0o077 == 0 {
		dirPerm = 0o700
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return stagedFile{}, fmt.Errorf("create artifact directory %q: %w", dir, err)
	}
	if info, err := os.Lstat(file.Path); err == nil {
		if !info.Mode().IsRegular() {
			return stagedFile{}, fmt.Errorf("%w: destination %q is not a regular file", ErrInvalidTarget, file.Path)
		}
		return stagedFile{}, fmt.Errorf("%w: %s", ErrExists, file.Path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return stagedFile{}, fmt.Errorf("inspect batch destination %q: %w", file.Path, err)
	}
	temp, err := os.CreateTemp(dir, "."+filepath.Base(file.Path)+".tmp-*")
	if err != nil {
		return stagedFile{}, fmt.Errorf("create batch temporary for %q: %w", file.Path, err)
	}
	tempPath := temp.Name()
	fail := func(stage string, cause error) (stagedFile, error) {
		_ = temp.Close()
		_ = os.Remove(tempPath)
		return stagedFile{}, fmt.Errorf("%s batch artifact %q: %w", stage, file.Path, cause)
	}
	if err := temp.Chmod(file.Perm); err != nil {
		return fail("set permissions on", err)
	}
	if err := writeAll(temp, file.Data); err != nil {
		return fail("write", err)
	}
	if err := temp.Sync(); err != nil {
		return fail("sync", err)
	}
	identity, err := temp.Stat()
	if err != nil {
		return fail("inspect", err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return stagedFile{}, fmt.Errorf("close batch artifact %q: %w", file.Path, err)
	}
	return stagedFile{file: file, temp: tempPath, identity: identity}, nil
}

// Commit publishes every staged artifact in deterministic path order. On an
// ordinary failure it removes only destinations created by this batch.
func (batch *Batch) Commit() error {
	if batch == nil {
		return fmt.Errorf("%w: nil batch", ErrInvalidTarget)
	}
	batch.mu.Lock()
	defer batch.mu.Unlock()
	if batch.finished {
		if batch.committed {
			return nil
		}
		return fmt.Errorf("%w: batch was aborted", ErrInvalidTarget)
	}
	if err := contextFailure(batch.ctx); err != nil {
		batch.abortLocked()
		return err
	}

	published := make([]stagedFile, 0, len(batch.staged))
	fail := func(cause error) error {
		for i := len(published) - 1; i >= 0; i-- {
			_ = removePublishedIfOwned(published[i])
		}
		batch.abortLocked()
		return cause
	}
	for _, staged := range batch.staged {
		if err := contextFailure(batch.ctx); err != nil {
			return fail(err)
		}
		if err := os.Link(staged.temp, staged.file.Path); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fail(fmt.Errorf("%w: %s", ErrExists, staged.file.Path))
			}
			return fail(fmt.Errorf("commit batch artifact %q: %w", staged.file.Path, err))
		}
		published = append(published, staged)
	}
	for _, staged := range batch.staged {
		if err := os.Remove(staged.temp); err != nil {
			return fail(fmt.Errorf("%w: remove temporary link for %q: %v", ErrDurability, staged.file.Path, err))
		}
	}
	directories := make(map[string]struct{}, len(batch.staged))
	for _, staged := range batch.staged {
		directories[filepath.Dir(staged.file.Path)] = struct{}{}
	}
	for directory := range directories {
		if err := syncDirectory(directory); err != nil {
			batch.finished, batch.committed = true, true
			return fmt.Errorf("%w: sync batch directory %q: %v", ErrDurability, directory, err)
		}
	}
	batch.finished, batch.committed = true, true
	return nil
}

func removePublishedIfOwned(staged stagedFile) error {
	entry, err := os.Lstat(staged.file.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if staged.identity == nil || !os.SameFile(entry, staged.identity) {
		return nil
	}
	return os.Remove(staged.file.Path)
}

// Abort removes staged temporary files. It is safe to call repeatedly.
func (batch *Batch) Abort() error {
	if batch == nil {
		return nil
	}
	batch.mu.Lock()
	defer batch.mu.Unlock()
	if batch.finished {
		return nil
	}
	batch.abortLocked()
	return nil
}

func (batch *Batch) abortLocked() {
	for _, staged := range batch.staged {
		_ = os.Remove(staged.temp)
	}
	batch.finished = true
}
