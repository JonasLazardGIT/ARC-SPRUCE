package credential

import (
	"fmt"
	"os"
	"path/filepath"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"golang.org/x/sys/unix"
)

func withExclusiveFileLock(path string, fn func() error) error {
	if path == "" {
		return fmt.Errorf("empty state path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir state dir: %w", err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open state lock: %w", err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("lock state: %w", err)
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN) //nolint:errcheck
	return fn()
}

func createCredentialFile(path string, data []byte, mode os.FileMode) error {
	return artifactio.WriteFile(path, data, mode, artifactio.CreateOnly)
}

func replaceCredentialLedger(path string, data []byte) error {
	return artifactio.WriteFile(path, data, 0o600, artifactio.Replace)
}
