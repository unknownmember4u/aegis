package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHashAndVerifyPassword(t *testing.T) {
	const pw = "correct-horse-battery-staple-42"

	h1, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	h2, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword second call: %v", err)
	}
	if h1 == h2 {
		t.Fatal("expected unique salts to produce distinct PHC hashes")
	}
	if !strings.HasPrefix(h1, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("unexpected PHC format: %s", h1)
	}

	ok, err := VerifyPassword(pw, h1)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword valid = (%v, %v), want (true, nil)", ok, err)
	}

	ok, err = VerifyPassword("wrong-password-12345", h1)
	if err != nil || ok {
		t.Fatalf("VerifyPassword mismatch = (%v, %v), want (false, nil)", ok, err)
	}

	// Short login attempt still fails verification cleanly without error.
	ok, err = VerifyPassword("short", h1)
	if err != nil || ok {
		t.Fatalf("VerifyPassword short wrong password = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestPasswordInputValidation(t *testing.T) {
	tooShort := strings.Repeat("a", MinPasswordLength-1)
	if _, err := HashPassword(tooShort); !errors.Is(err, ErrPasswordInvalid) {
		t.Fatalf("too short password error = %v, want ErrPasswordInvalid", err)
	}

	tooLong := strings.Repeat("a", MaxPasswordLength+1)
	if _, err := HashPassword(tooLong); !errors.Is(err, ErrPasswordInvalid) {
		t.Fatalf("too long password error = %v, want ErrPasswordInvalid", err)
	}
	if _, err := VerifyPassword(tooLong, DummyPasswordHash()); !errors.Is(err, ErrPasswordInvalid) {
		t.Fatalf("VerifyPassword too long error = %v, want ErrPasswordInvalid", err)
	}

	if _, err := HashPassword("valid-prefix-\x00-suffix"); !errors.Is(err, ErrPasswordInvalid) {
		t.Fatalf("null byte password error = %v, want ErrPasswordInvalid", err)
	}
	if _, err := VerifyPassword("", DummyPasswordHash()); !errors.Is(err, ErrPasswordInvalid) {
		t.Fatalf("VerifyPassword empty error = %v, want ErrPasswordInvalid", err)
	}
}

func TestVerifyPasswordRejectsMalformedAndUnsafeHashes(t *testing.T) {
	malformed := []struct {
		name string
		hash string
	}{
		{"empty", ""},
		{"whitespace", " $argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g"},
		{"wrong_parts", "$argon2id$v=19$m=65536,t=3,p=4$salt"},
		{"unsupported_alg_bcrypt", "$2a$10$abcdefghijklmnopqrstuv"},
		{"unsupported_alg_argon2i", "$argon2i$v=19$m=65536,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
		{"unsupported_version", "$argon2id$v=18$m=65536,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
		{"excessive_memory_dos", "$argon2id$v=19$m=4294967295,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
		{"too_low_memory", "$argon2id$v=19$m=64,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
		{"excessive_time", "$argon2id$v=19$m=65536,t=1000,p=4$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
		{"zero_threads", "$argon2id$v=19$m=65536,t=3,p=0$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
		{"short_salt", "$argon2id$v=19$m=65536,t=3,p=4$c2hvcnQ$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
		{"non_canonical_b64_padding", "$argon2id$v=19$m=65536,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg==$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="},
		{"duplicate_param", "$argon2id$v=19$m=65536,m=65536,p=4$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
		{"unknown_param", "$argon2id$v=19$m=65536,t=3,x=4$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"},
	}

	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := VerifyPassword("some-candidate-password", tc.hash)
			if ok {
				t.Fatal("expected VerifyPassword to return false")
			}
			if !errors.Is(err, ErrInvalidPasswordHash) {
				t.Fatalf("error = %v, want ErrInvalidPasswordHash", err)
			}
		})
	}
}

func TestDummyPasswordHashIsValid(t *testing.T) {
	ok, err := VerifyPassword("not-matching-password", DummyPasswordHash())
	if err != nil {
		t.Fatalf("VerifyPassword against DummyPasswordHash returned error: %v", err)
	}
	if ok {
		t.Fatal("expected DummyPasswordHash not to match arbitrary password")
	}
}

func TestPasswordHasherConcurrencyBoundAndValidation(t *testing.T) {
	if _, err := NewPasswordHasher(DefaultArgon2Params(), 0); err == nil {
		t.Fatal("expected error for maxConcurrent=0")
	}
	if _, err := NewPasswordHasher(DefaultArgon2Params(), 17); err == nil {
		t.Fatal("expected error for maxConcurrent=17")
	}
	overMem := DefaultArgon2Params()
	overMem.MemoryKiB = 256 * 1024
	if _, err := NewPasswordHasher(overMem, 2); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatalf("excessive memory params error = %v, want ErrInvalidPasswordHash", err)
	}

	lowCost := Argon2Params{
		Time:      1,
		MemoryKiB: 8 * 1024,
		Threads:   1,
		SaltLen:   16,
		KeyLen:    32,
	}
	hasher, err := NewPasswordHasher(lowCost, 1)
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}

	hash, err := hasher.Hash(context.Background(), "valid-passphrase-123")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}

	// Occupy the sole concurrency slot so a second concurrent Verify with a tight deadline fails closed.
	hasher.sem <- struct{}{}
	var wg sync.WaitGroup
	wg.Add(1)
	var busyErr error
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, busyErr = hasher.Verify(ctx, "valid-passphrase-123", hash)
	}()
	wg.Wait()
	<-hasher.sem

	if !errors.Is(busyErr, ErrAuthBusy) {
		t.Fatalf("saturated hasher error = %v, want ErrAuthBusy", busyErr)
	}

	// Once slot is free, verification succeeds normally.
	ok, err := hasher.Verify(context.Background(), "valid-passphrase-123", hash)
	if err != nil || !ok {
		t.Fatalf("Verify after release = (%v, %v), want (true, nil)", ok, err)
	}
}
