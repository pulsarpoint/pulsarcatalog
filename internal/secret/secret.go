// Package secret seals the values PulsarCatalog keeps in its database but must never show
// (publish credentials and the Wappalyzer GitHub token) with the machine's key, PC_SECRET_KEY.
//
// A value is sealed with AES-256-GCM and a random 12-byte nonce of its own; the purpose (the
// column it is stored in) is the additional data, so a value moved to another column does not
// open. The key is made once on the machine by the deploy and is never in git or in a
// database dump: a database restored onto another machine holds values that do not open
// there (ErrUnreadable), and they are entered again.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// KeySize is the size of the machine's key: 32 bytes (AES-256), written as 64 hex characters.
const KeySize = 32

// Key is the machine's key.
type Key struct{ aead cipher.AEAD }

// errBadKey never repeats the value it refuses.
var errBadKey = errors.New("PC_SECRET_KEY must be 64 hexadecimal characters (32 bytes)")

// ParseKey reads the key from its 64 hex characters (either case).
func ParseKey(h string) (*Key, error) {
	if len(h) != 2*KeySize {
		return nil, errBadKey
	}
	raw, err := hex.DecodeString(h)
	if err != nil {
		return nil, errBadKey
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, errBadKey
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errBadKey
	}
	return &Key{aead: aead}, nil
}

// ErrUnreadable is the error of a value that does not open with this key: sealed with another
// machine's key, for another purpose, or damaged.
var ErrUnreadable = errors.New("the value does not decrypt with this machine's key")

// Seal returns nonce || ciphertext of plain, bound to purpose.
func (k *Key) Seal(purpose, plain string) ([]byte, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.New("secret: no random nonce")
	}
	return k.aead.Seal(nonce, nonce, []byte(plain), []byte(purpose)), nil
}

// Open returns the plain value of sealed; ErrUnreadable when it does not open.
func (k *Key) Open(purpose string, sealed []byte) (string, error) {
	n := k.aead.NonceSize()
	if len(sealed) < n+k.aead.Overhead() {
		return "", ErrUnreadable
	}
	plain, err := k.aead.Open(nil, sealed[:n], sealed[n:], []byte(purpose))
	if err != nil {
		return "", ErrUnreadable
	}
	return string(plain), nil
}
