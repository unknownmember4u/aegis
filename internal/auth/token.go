package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
)

const (
	// SessionTokenByteLength is the raw entropy size of a session token (256 bits).
	SessionTokenByteLength = 32
	// SessionTokenEncodedLength is the exact base64url (unpadded) length of 32 bytes.
	SessionTokenEncodedLength = 43
)

var (
	// ErrTokenMalformed indicates a session token is missing or fails format/entropy checks.
	ErrTokenMalformed = errors.New("malformed session token")

	zeroBytes32 [SessionTokenByteLength]byte
)

// SessionToken wraps a newly generated raw session token and its SHA-256 digest.
// Formatting, JSON marshaling, and structured logging are deliberately blocked/redacted
// so raw tokens can only be extracted explicitly via Raw() when issuing a cookie.
type SessionToken struct {
	raw  string
	hash [32]byte
}

// GenerateSessionToken generates a 32-byte cryptographically random token encoded
// as unpadded base64url, alongside its SHA-256 digest for persistence.
func GenerateSessionToken() (SessionToken, error) {
	var rawBytes [SessionTokenByteLength]byte
	if _, err := rand.Read(rawBytes[:]); err != nil {
		return SessionToken{}, fmt.Errorf("generate session token: %w", err)
	}
	if subtle.ConstantTimeCompare(rawBytes[:], zeroBytes32[:]) == 1 {
		return SessionToken{}, errors.New("generated session token had zero entropy")
	}

	encoded := base64.RawURLEncoding.EncodeToString(rawBytes[:])
	digest := sha256.Sum256(rawBytes[:])
	return SessionToken{
		raw:  encoded,
		hash: digest,
	}, nil
}

// Raw returns the unpadded base64url token string for one-time cookie delivery.
func (t SessionToken) Raw() string {
	return t.raw
}

// Hash returns the 32-byte SHA-256 digest for storage or lookup.
func (t SessionToken) Hash() [32]byte {
	return t.hash
}

// String redacts the raw token to prevent accidental fmt/log leakage.
func (t SessionToken) String() string {
	return "[REDACTED]"
}

// GoString redacts the raw token in %#v formatting.
func (t SessionToken) GoString() string {
	return "auth.SessionToken{[REDACTED]}"
}

// LogValue redacts the raw token in slog output.
func (t SessionToken) LogValue() slog.Value {
	return slog.StringValue("[REDACTED]")
}

// MarshalJSON refuses to serialize a raw SessionToken into JSON payloads.
func (t SessionToken) MarshalJSON() ([]byte, error) {
	return nil, errors.New("raw session token cannot be serialized to JSON")
}

// MarshalText refuses to serialize a raw SessionToken into text encodings.
func (t SessionToken) MarshalText() ([]byte, error) {
	return nil, errors.New("raw session token cannot be serialized to text")
}

// HashSessionToken validates a base64url-encoded 32-byte session token without
// allocating unnecessary state and returns its SHA-256 digest.
func HashSessionToken(raw string) ([32]byte, error) {
	if len(raw) != SessionTokenEncodedLength {
		return [32]byte{}, ErrTokenMalformed
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(decoded) != SessionTokenByteLength {
		return [32]byte{}, ErrTokenMalformed
	}
	if subtle.ConstantTimeCompare(decoded, zeroBytes32[:]) == 1 {
		return [32]byte{}, ErrTokenMalformed
	}
	return sha256.Sum256(decoded), nil
}
