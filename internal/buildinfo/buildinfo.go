// Package buildinfo reports release and runtime provenance. It is deliberately
// outside workflow: source inspection and executable hashing never participate
// in a protocol operation.
package buildinfo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"arc-spruce.invalid/artifact/decs"
	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/sourceintegrity"
	"arc-spruce.invalid/artifact/piop"
)

// Linker-populated release identity. A release build must set all three.
var (
	ReleaseCommit string
	ReleaseDirty  string
	SourceDigest  string
)

// Info identifies the source, executable, and automatically selected backend.
type Info struct {
	BuildMode               string `json:"build_mode"`
	Workers                 int    `json:"workers"`
	ReleaseCommit           string `json:"release_commit"`
	Dirty                   bool   `json:"dirty"`
	SourceDigestAlgorithm   string `json:"source_digest_algorithm"`
	SourceDigest            string `json:"source_digest"`
	BuildDigest             string `json:"build_digest"`
	SHA3Backend             string `json:"sha3_backend"`
	FormalEvaluationBackend string `json:"formal_evaluation_backend"`
	DECSLeafBackend         string `json:"decs_leaf_hash_backend"`
	DECSLeafBatchWidth      int    `json:"decs_leaf_batch_width"`
	DECSChunkLeaves         int    `json:"decs_chunk_leaves"`
	NativeFallbackPolicy    string `json:"native_fallback_policy"`
}

// Read resolves bounded release provenance without changing external state.
func Read(ctx context.Context) (Info, error) {
	if ctx == nil {
		return Info{}, fmt.Errorf("nil build-info context")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	commit, dirty, source, err := sourceIdentity(ctx)
	if err != nil {
		return Info{}, err
	}
	build, err := executableDigest()
	if err != nil {
		return Info{}, err
	}
	leafBackend := decs.ActiveLeafCommitBackend()
	if err := validateBackend(leafBackend); err != nil {
		return Info{}, err
	}
	return Info{
		BuildMode: buildMode, Workers: runtime.GOMAXPROCS(0),
		ReleaseCommit: commit, Dirty: dirty, SourceDigestAlgorithm: sourceintegrity.Algorithm,
		SourceDigest: source, BuildDigest: build, SHA3Backend: string(piop.ActiveSHA3Backend()),
		FormalEvaluationBackend: decs.ActiveFormalEvaluationBackend(),
		DECSLeafBackend:         leafBackend.Name, DECSLeafBatchWidth: leafBackend.BatchWidth,
		DECSChunkLeaves: leafBackend.ChunkLeaves, NativeFallbackPolicy: leafBackend.FallbackPolicy,
	}, nil
}

// ValidateRuntime rejects a native-tagged executable when the required ARM64
// kernel is unavailable. Portable builds deliberately accept Go's runtime
// SHA-3 dispatch while retaining scalar formal and leaf processing.
func ValidateRuntime() error {
	return validateBackend(decs.ActiveLeafCommitBackend())
}

func validateBackend(leaf decs.LeafCommitBackendInfo) error {
	if buildMode != "native-arm64" {
		if leaf.Native || leaf.FormalEvaluation != "scalar-u64" || leaf.Name != "go-scalar-shake256" {
			return fmt.Errorf("portable build selected a non-portable DECS backend")
		}
		return nil
	}
	if !leaf.Native || leaf.Name != "arm64-neon+xkcp-shake256x4" || leaf.FormalEvaluation != "arm64-neon-u32x4" {
		return fmt.Errorf("native ARM64 build requires the Apple ARMv8.2 SHA-3 x4 leaf kernel; full fallback is disabled")
	}
	return nil
}

func sourceIdentity(ctx context.Context) (string, bool, string, error) {
	configured := ReleaseCommit != "" || ReleaseDirty != "" || SourceDigest != ""
	if configured {
		if !validCommit(ReleaseCommit) || !validDigest(SourceDigest) || (ReleaseDirty != "true" && ReleaseDirty != "false") {
			return "", false, "", fmt.Errorf("incomplete or malformed linker release identity")
		}
		return ReleaseCommit, ReleaseDirty == "true", SourceDigest, nil
	}
	rootCommand := exec.CommandContext(ctx, "git", "rev-parse", "--show-toplevel")
	rootBytes, err := rootCommand.Output()
	if err != nil {
		return "", false, "", fmt.Errorf("resolve source checkout: %w", err)
	}
	root := strings.TrimSpace(string(rootBytes))
	commit := buildSetting("vcs.revision")
	if !validCommit(commit) {
		commitCommand := exec.CommandContext(ctx, "git", "rev-parse", "HEAD")
		commitCommand.Dir = root
		value, commandErr := commitCommand.Output()
		if commandErr != nil {
			return "", false, "", fmt.Errorf("resolve source commit: %w", commandErr)
		}
		commit = strings.TrimSpace(string(value))
	}
	statusCommand := exec.CommandContext(ctx, "git", "status", "--porcelain", "--untracked-files=normal")
	statusCommand.Dir = root
	status, err := statusCommand.Output()
	if err != nil {
		return "", false, "", fmt.Errorf("resolve source dirty state: %w", err)
	}
	snapshot, err := sourceintegrity.ComputeContext(ctx, root)
	if err != nil {
		return "", false, "", err
	}
	return commit, len(status) != 0, snapshot.Digest, nil
}

func buildSetting(name string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, setting := range info.Settings {
		if setting.Key == name {
			return setting.Value
		}
	}
	return ""
}

func executableDigest() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable: %w", err)
	}
	data, err := artifactio.ReadRegularFile(path, 256<<20)
	if err != nil {
		return "", fmt.Errorf("read executable: %w", err)
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func validCommit(value string) bool {
	return len(value) == 40 && value == strings.ToLower(value) && validHex(value)
}

func validDigest(value string) bool {
	return len(value) == 64 && value == strings.ToLower(value) && validHex(value)
}

func validHex(value string) bool {
	_, err := hex.DecodeString(value)
	return err == nil
}
