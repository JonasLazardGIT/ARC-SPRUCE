package workflow

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"arc-spruce.invalid/artifact/credential"
)

const workspaceSchema = "spruce.workspace"

type workspaceMetadata struct {
	Schema         string               `json:"schema"`
	ProfileID      credential.ProfileID `json:"profile_id"`
	ManifestDigest string               `json:"manifest_digest"`
}

type workspacePaths struct {
	Root            string
	PublicParams    string
	BMatrix         string
	NTRUParams      string
	NTRUPublic      string
	NTRUPrivate     string
	HolderSecret    string
	CommitRequest   string
	Submission      string
	Response        string
	NTRUSignature   string
	VerifierKey     string
	CredentialState string
	NonceUsage      string
	Presentation    string
	VerifierState   string
	LifecycleReport string
}

func prepareWorkspace(profile credential.Profile, root string) (workspacePaths, error) {
	root = strings.TrimSpace(root)
	if root == "" || filepath.Clean(root) == "." {
		return workspacePaths{}, fmt.Errorf("workspace is required and must name a dedicated directory")
	}
	absRoot, err := absoluteWorkspaceRoot(root)
	if err != nil {
		return workspacePaths{}, err
	}
	if err := ensureWorkspaceDirectory(absRoot, 0o700); err != nil {
		return workspacePaths{}, err
	}
	for _, directory := range []struct {
		name string
		mode os.FileMode
	}{
		{"public", 0o755},
		{"exchange", 0o755},
		{"issuer-private", 0o700},
		{"holder-private", 0o700},
		{"verifier-private", 0o700},
		{"reports", 0o755},
	} {
		if err := ensureWorkspaceDirectory(filepath.Join(absRoot, directory.name), directory.mode); err != nil {
			return workspacePaths{}, err
		}
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return workspacePaths{}, fmt.Errorf("derive workspace profile identity: %w", err)
	}
	metadata := workspaceMetadata{
		Schema: workspaceSchema, ProfileID: profile.ID, ManifestDigest: manifestDigest,
	}
	metadataPath := filepath.Join(absRoot, "metadata.json")
	if err := bindWorkspace(metadataPath, metadata); err != nil {
		return workspacePaths{}, err
	}
	public := filepath.Join(absRoot, "public")
	exchange := filepath.Join(absRoot, "exchange")
	issuerPrivate := filepath.Join(absRoot, "issuer-private")
	holderPrivate := filepath.Join(absRoot, "holder-private")
	verifierPrivate := filepath.Join(absRoot, "verifier-private")
	reports := filepath.Join(absRoot, "reports")
	return workspacePaths{
		Root:            absRoot,
		PublicParams:    filepath.Join(public, fmt.Sprintf("credential_public.%s.json", profile.PrimitiveProfileID)),
		BMatrix:         filepath.Join(public, fmt.Sprintf("Bmatrix.%s.json", profile.PrimitiveProfileID)),
		NTRUParams:      filepath.Join(public, "ntru_params.json"),
		NTRUPublic:      filepath.Join(public, "ntru_public.json"),
		NTRUPrivate:     filepath.Join(issuerPrivate, "ntru_private.json"),
		HolderSecret:    filepath.Join(holderPrivate, "holder_secret.json"),
		CommitRequest:   filepath.Join(exchange, "commit_request.json"),
		Submission:      filepath.Join(exchange, "presign_submission.json"),
		Response:        filepath.Join(exchange, "issue_response.json"),
		NTRUSignature:   filepath.Join(exchange, "ntru_signature.json"),
		VerifierKey:     filepath.Join(verifierPrivate, "intgenisis_verifier_key.json"),
		CredentialState: filepath.Join(holderPrivate, "credential_state.intgenisis"),
		NonceUsage:      filepath.Join(holderPrivate, "holder_nonce_usage.json"),
		Presentation:    filepath.Join(exchange, "presentation.intgenisis"),
		VerifierState:   filepath.Join(verifierPrivate, "accepted_tags.json"),
		LifecycleReport: filepath.Join(reports, "profile-run.json"),
	}, nil
}

func absoluteWorkspaceRoot(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve workspace: %w", err)
	}
	absolute = filepath.Clean(absolute)
	if absolute == filepath.VolumeName(absolute)+string(filepath.Separator) {
		return "", fmt.Errorf("workspace cannot be a filesystem root")
	}
	if info, statErr := os.Lstat(absolute); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("workspace path is a symlink: %s", absolute)
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("inspect workspace path %s: %w", absolute, statErr)
	}
	absolute, err = resolveTopLevelWorkspaceAlias(absolute)
	if err != nil {
		return "", err
	}
	if err := validateWorkspaceAncestorChain(absolute); err != nil {
		return "", err
	}

	// Resolve platform aliases in the already-existing prefix (for example
	// Darwin's /var -> /private/var) and append only nonexistent path elements.
	// A user-supplied symlink at the workspace or nearest existing ancestor is
	// rejected rather than followed.
	current := absolute
	var missing []string
	for {
		info, statErr := os.Lstat(current)
		switch {
		case statErr == nil:
			if info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("workspace path or ancestor is a symlink: %s", current)
			}
			if !info.IsDir() {
				return "", fmt.Errorf("workspace path or ancestor is not a directory: %s", current)
			}
			resolved, resolveErr := filepath.EvalSymlinks(current)
			if resolveErr != nil {
				return "", fmt.Errorf("resolve workspace ancestor %s: %w", current, resolveErr)
			}
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			resolved = filepath.Clean(resolved)
			if err := validateWorkspaceAncestorChain(resolved); err != nil {
				return "", err
			}
			return resolved, nil
		case !errors.Is(statErr, os.ErrNotExist):
			return "", fmt.Errorf("inspect workspace path %s: %w", current, statErr)
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", fmt.Errorf("workspace has no existing directory ancestor: %s", absolute)
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

func resolveTopLevelWorkspaceAlias(path string) (string, error) {
	volumeRoot := filepath.VolumeName(path) + string(filepath.Separator)
	relative := strings.TrimPrefix(path, volumeRoot)
	components := strings.Split(relative, string(filepath.Separator))
	if len(components) == 0 || components[0] == "" {
		return path, nil
	}
	top := filepath.Join(volumeRoot, components[0])
	info, err := os.Lstat(top)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect top-level workspace ancestor %s: %w", top, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	resolved, err := filepath.EvalSymlinks(top)
	if err != nil {
		return "", fmt.Errorf("resolve top-level workspace alias %s: %w", top, err)
	}
	target, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspect top-level workspace alias target %s: %w", resolved, err)
	}
	if !target.IsDir() {
		return "", fmt.Errorf("top-level workspace alias is not a directory: %s", top)
	}
	for _, component := range components[1:] {
		if component != "" {
			resolved = filepath.Join(resolved, component)
		}
	}
	return filepath.Clean(resolved), nil
}

func validateWorkspaceAncestorChain(path string) error {
	volume := filepath.VolumeName(path)
	current := volume + string(filepath.Separator)
	relative := strings.TrimPrefix(path, current)
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect workspace ancestor %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("workspace path or ancestor is a symlink: %s", current)
		}
		if !info.IsDir() {
			return fmt.Errorf("workspace path or ancestor is not a directory: %s", current)
		}
	}
	return nil
}

func ensureWorkspaceDirectory(path string, mode os.FileMode) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("workspace directory must be absolute: %s", path)
	}
	if mode == 0 || mode&^os.ModePerm != 0 {
		return fmt.Errorf("invalid workspace directory mode %#o", mode)
	}
	if err := validateWorkspaceAncestorChain(path); err != nil {
		return err
	}

	current := path
	var missing []string
	for {
		info, err := os.Lstat(current)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("workspace path or ancestor is not a directory: %s", current)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect workspace directory %s: %w", current, err)
		}
		parent := filepath.Dir(current)
		if parent == current {
			return fmt.Errorf("workspace has no existing directory ancestor: %s", path)
		}
		missing = append(missing, current)
		current = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], mode); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return fmt.Errorf("create workspace directory %s: %w", missing[i], err)
			}
		}
		info, err := os.Lstat(missing[i])
		if err != nil {
			return fmt.Errorf("inspect created workspace directory %s: %w", missing[i], err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("workspace path or ancestor is not a directory: %s", missing[i])
		}
	}
	return enforceWorkspaceDirectoryMode(path, mode)
}

func enforceWorkspaceDirectoryMode(path string, mode os.FileMode) error {
	entry, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect workspace directory %s: %w", path, err)
	}
	if entry.Mode()&os.ModeSymlink != 0 || !entry.IsDir() {
		return fmt.Errorf("workspace path is not a directory: %s", path)
	}
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open workspace directory %s: %w", path, err)
	}
	defer directory.Close()
	opened, err := directory.Stat()
	if err != nil {
		return fmt.Errorf("inspect open workspace directory %s: %w", path, err)
	}
	if !opened.IsDir() || !os.SameFile(entry, opened) {
		return fmt.Errorf("workspace directory changed during inspection: %s", path)
	}
	if err := directory.Chmod(mode); err != nil {
		return fmt.Errorf("set workspace directory mode %s: %w", path, err)
	}
	updated, err := directory.Stat()
	if err != nil {
		return fmt.Errorf("verify workspace directory mode %s: %w", path, err)
	}
	if updated.Mode().Perm() != mode.Perm() {
		return fmt.Errorf("workspace directory %s mode=%#o want=%#o", path, updated.Mode().Perm(), mode.Perm())
	}
	return nil
}

func bindWorkspace(path string, want workspaceMetadata) error {
	var found workspaceMetadata
	if err := readJSONFile(path, &found); err == nil {
		if found != want {
			return fmt.Errorf("workspace is bound to a different profile or manifest; create a new workspace and rerun setup and issuance")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read workspace identity: %w", err)
	}
	if err := writeJSONFile(path, want, 0o644); err != nil {
		return fmt.Errorf("write workspace identity: %w", err)
	}
	return nil
}
