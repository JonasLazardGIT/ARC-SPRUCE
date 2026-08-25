//go:build spruce_arm64_native && (!darwin || !arm64 || !cgo)

package buildinfo

// This intentionally fails a direct tagged build before it can claim native
// acceleration on an unsupported platform.
var _ = spruce_arm64_native_requires_darwin_arm64_and_cgo
