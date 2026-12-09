package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestGenerateAndHashSessionToken(t *testing.T) {
	seenRaw := make(map[string]struct{}, 64)
	seenHash := make(map[[32]byte]struct{}, 64)

	for i := 0; i < 64; i++ {
		tok, err := GenerateSessionToken()
		if err != nil {
			t.Fatalf("GenerateSessionToken(%d): %v", i, err)
		}

		raw := tok.Raw()
		if len(raw) != SessionTokenEncodedLength {
			t.Fatalf("token length = %d, want %d", len(raw), SessionTokenEncodedLength)
		}
		if strings.Contains(raw, "=") || strings.ContainsAny(raw, "+/") {
			t.Fatalf("token is not unpadded base64url: %q", raw)
		}
		if _, dup := seenRaw[raw]; dup {
			t.Fatalf("duplicate generated token %q", raw)
		}
		seenRaw[raw] = struct{}{}

		hash := tok.Hash()
		if _, dup := seenHash[hash]; dup {
			t.Fatal("duplicate token hash generated")
		}
		seenHash[hash] = struct{}{}

		parsedHash, err := HashSessionToken(raw)
		if err != nil {
			t.Fatalf("HashSessionToken(%d): %v", i, err)
		}
		if parsedHash != hash {
			t.Fatalf("parsed hash mismatch: got %x, want %x", parsedHash, hash)
		}

		decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
		if err != nil {
			t.Fatalf("decode raw token: %v", err)
		}
		expected := sha256.Sum256(decoded)
		if parsedHash != expected {
			t.Fatalf("SHA-256 mismatch: got %x, want %x", parsedHash, expected)
		}
	}
}

func TestSessionTokenNeverLogsOrSerializesRawValue(t *testing.T) {
	tok, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("GenerateSessionToken: %v", err)
	}
	raw := tok.Raw()

	if strings.Contains(fmt.Sprintf("%v %+v %#v", tok, tok, tok), raw) {
		t.Fatal("fmt formatting leaked raw session token")
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("session", "token", tok)
	if strings.Contains(logBuf.String(), raw) {
		t.Fatalf("slog output leaked raw session token: %s", logBuf.String())
	}

	if _, err := json.Marshal(tok); err == nil {
		t.Fatal("expected json.Marshal(SessionToken) to fail")
	}
	if _, err := tok.MarshalText(); err == nil {
		t.Fatal("expected MarshalText(SessionToken) to fail")
	}
}

func TestHashSessionTokenRejectsMalformedInput(t *testing.T) {
	allZero := base64.RawURLEncoding.EncodeToString(make([]byte, SessionTokenByteLength))
	// Non-canonical trailing bit on last character of 32-byte base64url string.
	tok, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("GenerateSessionToken: %v", err)
	}
	// Flip last char to an invalid trailing-bit variant ('B' vs 'A' or 'z' vs 'A')
	nonCanonical := tok.Raw()[:42] + "B"
	if nonCanonical == tok.Raw() {
		nonCanonical = tok.Raw()[:42] + "C"
	}

	malformed := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"short", "abc"},
		{"too_long", tok.Raw() + "A"},
		{"with_padding", tok.Raw()[:42] + "="},
		{"with_whitespace", " " + tok.Raw()[:42]},
		{"standard_base64_chars", strings.Repeat("+", 43)},
		{"all_zeros", allZero},
		{"non_canonical_trailing_bits", nonCanonical},
	}

	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := HashSessionToken(tc.raw); !errors.Is(err, ErrTokenMalformed) {
				t.Fatalf("HashSessionToken(%q) error = %v, want ErrTokenMalformed", tc.raw, err)
			}
		})
	}
}
