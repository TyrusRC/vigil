// Command signrelease signs a release's checksums.txt with the Ed25519 key
// held only as a GitHub Actions secret, run from the release workflow. It is
// not part of the published vigil binary — a separate main package, never
// imported by cmd/vigil.
//
// Usage: signrelease <input-file> <output-signature-file>
// Reads the signing key seed (base64, 32 bytes) from VIGIL_RELEASE_SIGNING_KEY.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: signrelease <input-file> <output-signature-file>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "signrelease:", err)
		os.Exit(1)
	}
}

func run(inPath, outPath string) error {
	seedB64 := os.Getenv("VIGIL_RELEASE_SIGNING_KEY")
	if seedB64 == "" {
		return fmt.Errorf("VIGIL_RELEASE_SIGNING_KEY is not set")
	}
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil {
		return fmt.Errorf("decode signing key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return fmt.Errorf("signing key seed is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)

	data, err := os.ReadFile(inPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", inPath, err)
	}
	sig := ed25519.Sign(priv, data)
	encoded := base64.StdEncoding.EncodeToString(sig) + "\n"
	if err := os.WriteFile(outPath, []byte(encoded), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}
	return nil
}
