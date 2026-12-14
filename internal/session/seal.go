package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/scrypt"
)

// Saved sessions are sealed with AES-256-GCM. The key comes from, in order:
//   - VIGIL_SESSION_KEY: a passphrase you supply (nothing to back up but the
//     passphrase itself), stretched with scrypt;
//   - the key file ~/.vigil/session.key, created on first use with a random key.
//
// Lose the key and the saved sessions cannot be opened; they only hold cookies,
// so the fix is to log in again.
const (
	// KeyEnv names the environment variable holding a session passphrase.
	KeyEnv = "VIGIL_SESSION_KEY"

	sealPrefix  = "vigil-sealed-v1:"
	keyFileName = "session.key"
	keyBytes    = 32
)

// A fixed salt is acceptable here: the passphrase protects a local file, and a
// per-install random key file is the recommended path. It only stops a generic
// precomputed table.
var passphraseSalt = []byte("vigil/session/v1")

// KeyFile is the location of the generated key for a store directory
// (…/sessions → …/session.key).
func KeyFile(storeDir string) string {
	return filepath.Join(filepath.Dir(storeDir), keyFileName)
}

// loadKey returns the sealing key, creating the key file when create is true
// and no passphrase is set.
func loadKey(storeDir string, create bool) ([]byte, error) {
	if pass := os.Getenv(KeyEnv); pass != "" {
		key, err := scrypt.Key([]byte(pass), passphraseSalt, 1<<15, 8, 1, keyBytes)
		if err != nil {
			return nil, fmt.Errorf("derive session key: %w", err)
		}
		return key, nil
	}
	path := KeyFile(storeDir)
	data, err := os.ReadFile(path)
	if err == nil {
		key, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil || len(key) != keyBytes {
			return nil, fmt.Errorf("session key file %s is corrupt", path)
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if !create {
		return nil, fmt.Errorf("session key file %s is missing: sessions saved with it cannot be opened (log in again)", path)
	}
	key := make([]byte, keyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// O_EXCL so two scans starting together never overwrite each other's key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return loadKey(storeDir, false)
		}
		return nil, err
	}
	defer f.Close()
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err != nil {
		return nil, err
	}
	return key, nil
}

func seal(key, plain []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	box := gcm.Seal(nonce, nonce, plain, nil)
	return []byte(sealPrefix + base64.StdEncoding.EncodeToString(box)), nil
}

// open decrypts a sealed file. Data without the seal prefix is returned as is,
// so sessions written before encryption existed still load (and are re-sealed
// on their next save).
func open(key, data []byte) (plain []byte, wasSealed bool, err error) {
	text := strings.TrimSpace(string(data))
	body, ok := strings.CutPrefix(text, sealPrefix)
	if !ok {
		return data, false, nil
	}
	box, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, true, errors.New("sealed session is corrupt")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, true, err
	}
	if len(box) < gcm.NonceSize() {
		return nil, true, errors.New("sealed session is corrupt")
	}
	plain, err = gcm.Open(nil, box[:gcm.NonceSize()], box[gcm.NonceSize():], nil)
	if err != nil {
		return nil, true, errors.New("cannot decrypt session: wrong key (check VIGIL_SESSION_KEY or restore session.key)")
	}
	return plain, true, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// KeyFingerprint is a short, non-reversible id of the active key, so two
// machines can confirm they hold the same key without printing it.
func KeyFingerprint(storeDir string) (string, error) {
	key, err := loadKey(storeDir, false)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("fp:"), key...))
	return fmt.Sprintf("%x", sum[:6]), nil
}
