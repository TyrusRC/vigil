package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// checksumsSigAsset is the release file holding an Ed25519 signature (base64,
// one line) over checksums.txt, produced by cmd/signrelease in the release
// workflow from a private key held only as a GitHub Actions secret.
const checksumsSigAsset = checksumsAsset + ".sig"

// releasePublicKeyHex is the Ed25519 public key that verifies every release's
// checksums.txt. It is a var, not a const, so a test can substitute a
// throwaway key without touching the production value. Generated once; the
// matching private key is never stored in this repository.
var releasePublicKeyHex = "1a7f7d7c8bdabdf6479e53758294dec93cc58fcae4de183262965acad0d7adbb"

// releasePublicKey decodes the embedded public key.
func releasePublicKey() (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(releasePublicKeyHex)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("update: invalid embedded release public key")
	}
	return ed25519.PublicKey(b), nil
}

// verifyChecksumsSignature checks that sigText (the checksums.txt.sig asset,
// base64) is a valid Ed25519 signature of listing (the checksums.txt asset)
// under the embedded release public key. A checksum match alone only proves
// the binary matches checksums.txt; this proves checksums.txt itself was
// produced by the release workflow's signing key, not substituted alongside a
// tampered binary by anyone who can publish to the repository without that key.
func verifyChecksumsSignature(listing, sigText []byte) error {
	pub, err := releasePublicKey()
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil {
		return fmt.Errorf("update: malformed %s: %w", checksumsSigAsset, err)
	}
	if !ed25519.Verify(pub, listing, sig) {
		return fmt.Errorf("update: %s signature does not match %s — refusing an update that may have been tampered with", checksumsSigAsset, checksumsAsset)
	}
	return nil
}
