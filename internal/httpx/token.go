package httpx

import (
	"crypto/sha256"
	"encoding/hex"
)

// TokenHash is how a session token is stored: the hex SHA-256 of the token.
func TokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}
