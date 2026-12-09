package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	// MinPasswordLength is the minimum accepted plaintext password length in bytes.
	MinPasswordLength = 12
	// MaxPasswordLength is the maximum accepted plaintext password length in bytes
	// to bound CPU/memory work during Argon2id key derivation.
	MaxPasswordLength = 128

	// DefaultArgon2Time is the default Argon2id iteration count (OWASP-aligned with 64 MiB memory).
	DefaultArgon2Time uint32 = 3
	// DefaultArgon2MemoryKiB is the default Argon2id memory cost in KiB (64 MiB).
	DefaultArgon2MemoryKiB uint32 = 64 * 1024
	// DefaultArgon2Threads is the default Argon2id parallelism degree.
	DefaultArgon2Threads uint8 = 4
	// DefaultArgon2SaltLen is the default salt length in bytes (128 bits).
	DefaultArgon2SaltLen = 16
	// DefaultArgon2KeyLen is the default derived key length in bytes (256 bits).
	DefaultArgon2KeyLen uint32 = 32

	// DefaultArgon2MaxConcurrent caps simultaneous Argon2id key derivations to bound peak memory.
	DefaultArgon2MaxConcurrent = 4
	minArgon2MaxConcurrent     = 1
	maxArgon2MaxConcurrent     = 16
	defaultArgon2WaitTimeout   = 5 * time.Second

	minArgon2Time      uint32 = 1
	maxArgon2Time      uint32 = 16
	minArgon2MemoryKiB uint32 = 8 * 1024   // 8 MiB floor to reject dangerously weak hashes
	maxArgon2MemoryKiB uint32 = 128 * 1024 // 128 MiB ceiling to bound per-call memory
	minArgon2Threads   uint8  = 1
	maxArgon2Threads   uint8  = 16
	minArgon2SaltLen          = 16
	maxArgon2SaltLen          = 64
	minArgon2KeyLen    uint32 = 16
	maxArgon2KeyLen    uint32 = 64

	maxEncodedHashLen = 512
)

var (
	// ErrPasswordInvalid indicates a password violates length or structural requirements.
	ErrPasswordInvalid = errors.New("password violates length or character requirements")
	// ErrInvalidPasswordHash indicates an encoded PHC password hash is malformed,
	// uses an unsupported algorithm/version, or exceeds safe cost bounds.
	ErrInvalidPasswordHash = errors.New("invalid or unsupported password hash")
	// ErrAuthBusy indicates the Argon2id concurrency limit was reached and the caller's wait timed out or was cancelled.
	ErrAuthBusy = errors.New("password verification capacity temporarily saturated")

	defaultPasswordHasher = mustNewPasswordHasher(DefaultArgon2Params(), DefaultArgon2MaxConcurrent)
)

// Argon2Params configures Argon2id key derivation parameters.
type Argon2Params struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
	SaltLen   int
	KeyLen    uint32
}

// DefaultArgon2Params returns the documented baseline Argon2id parameters:
// memory=64 MiB (65536 KiB), time=3, threads=4, salt=16 bytes, key=32 bytes.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Time:      DefaultArgon2Time,
		MemoryKiB: DefaultArgon2MemoryKiB,
		Threads:   DefaultArgon2Threads,
		SaltLen:   DefaultArgon2SaltLen,
		KeyLen:    DefaultArgon2KeyLen,
	}
}

// Validate checks that Argon2id parameters lie within safe cryptographic and memory bounds.
func (p Argon2Params) Validate() error {
	if p.Time < minArgon2Time || p.Time > maxArgon2Time {
		return fmt.Errorf("%w: argon2 time %d out of bounds [%d,%d]", ErrInvalidPasswordHash, p.Time, minArgon2Time, maxArgon2Time)
	}
	if p.MemoryKiB < minArgon2MemoryKiB || p.MemoryKiB > maxArgon2MemoryKiB {
		return fmt.Errorf("%w: argon2 memory %d KiB out of bounds [%d,%d]", ErrInvalidPasswordHash, p.MemoryKiB, minArgon2MemoryKiB, maxArgon2MemoryKiB)
	}
	if p.Threads < minArgon2Threads || p.Threads > maxArgon2Threads {
		return fmt.Errorf("%w: argon2 threads %d out of bounds [%d,%d]", ErrInvalidPasswordHash, p.Threads, minArgon2Threads, maxArgon2Threads)
	}
	if p.SaltLen < minArgon2SaltLen || p.SaltLen > maxArgon2SaltLen {
		return fmt.Errorf("%w: argon2 salt length %d out of bounds [%d,%d]", ErrInvalidPasswordHash, p.SaltLen, minArgon2SaltLen, maxArgon2SaltLen)
	}
	if p.KeyLen < minArgon2KeyLen || p.KeyLen > maxArgon2KeyLen {
		return fmt.Errorf("%w: argon2 key length %d out of bounds [%d,%d]", ErrInvalidPasswordHash, p.KeyLen, minArgon2KeyLen, maxArgon2KeyLen)
	}
	return nil
}

// ValidateArgon2MaxConcurrent validates the concurrency bound for Argon2id derivations.
func ValidateArgon2MaxConcurrent(n int) error {
	if n < minArgon2MaxConcurrent || n > maxArgon2MaxConcurrent {
		return fmt.Errorf("argon2 max concurrent %d out of bounds [%d,%d]", n, minArgon2MaxConcurrent, maxArgon2MaxConcurrent)
	}
	return nil
}

// PasswordHasher performs Argon2id password hashing and verification with bounded
// concurrency to prevent memory exhaustion under simultaneous authentication requests.
type PasswordHasher struct {
	params Argon2Params
	sem    chan struct{}
}

// NewPasswordHasher constructs a concurrency-bounded PasswordHasher.
func NewPasswordHasher(params Argon2Params, maxConcurrent int) (*PasswordHasher, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateArgon2MaxConcurrent(maxConcurrent); err != nil {
		return nil, err
	}
	return &PasswordHasher{
		params: params,
		sem:    make(chan struct{}, maxConcurrent),
	}, nil
}

func mustNewPasswordHasher(params Argon2Params, maxConcurrent int) *PasswordHasher {
	h, err := NewPasswordHasher(params, maxConcurrent)
	if err != nil {
		panic(err)
	}
	return h
}

// ValidatePasswordInput enforces password length and null-byte boundaries for newly set passwords.
func ValidatePasswordInput(password string) error {
	if len(password) < MinPasswordLength {
		return fmt.Errorf("%w: password must be at least %d bytes", ErrPasswordInvalid, MinPasswordLength)
	}
	if len(password) > MaxPasswordLength {
		return fmt.Errorf("%w: password must be at most %d bytes", ErrPasswordInvalid, MaxPasswordLength)
	}
	if strings.ContainsRune(password, '\x00') {
		return fmt.Errorf("%w: password must not contain null bytes", ErrPasswordInvalid)
	}
	return nil
}

// Hash hashes password using the hasher's configured Argon2id parameters, bounded by ctx.
func (h *PasswordHasher) Hash(ctx context.Context, password string) (string, error) {
	return h.hashWithParams(ctx, password, h.params)
}

func (h *PasswordHasher) hashWithParams(ctx context.Context, password string, params Argon2Params) (string, error) {
	if err := ValidatePasswordInput(password); err != nil {
		return "", err
	}
	if err := params.Validate(); err != nil {
		return "", err
	}

	salt := make([]byte, params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate argon2 salt: %w", err)
	}

	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()

	derived := argon2.IDKey([]byte(password), salt, params.Time, params.MemoryKiB, params.Threads, params.KeyLen)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.MemoryKiB,
		params.Time,
		params.Threads,
		b64.EncodeToString(salt),
		b64.EncodeToString(derived),
	), nil
}

// Verify verifies password against a PHC-encoded Argon2id hash with parameter bounds,
// concurrency bounding, and constant-time comparison.
func (h *PasswordHasher) Verify(ctx context.Context, password, encodedHash string) (bool, error) {
	if len(password) == 0 || len(password) > MaxPasswordLength || strings.ContainsRune(password, '\x00') {
		return false, ErrPasswordInvalid
	}

	params, salt, expectedKey, err := parsePHCArgon2id(encodedHash)
	if err != nil {
		return false, err
	}

	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()

	derived := argon2.IDKey([]byte(password), salt, params.Time, params.MemoryKiB, params.Threads, params.KeyLen)
	match := subtle.ConstantTimeCompare(derived, expectedKey) == 1
	return match, nil
}

func (h *PasswordHasher) acquire(ctx context.Context) error {
	if h == nil || cap(h.sem) == 0 {
		return errors.New("password hasher is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case h.sem <- struct{}{}:
		return nil
	default:
	}
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrAuthBusy, ctx.Err())
	}
}

func (h *PasswordHasher) release() {
	<-h.sem
}

// HashPassword hashes a plaintext password with Argon2id using DefaultArgon2Params
// and a cryptographically random 16-byte salt, returning a PHC-encoded string.
func HashPassword(password string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultArgon2WaitTimeout)
	defer cancel()
	return defaultPasswordHasher.Hash(ctx, password)
}

// HashPasswordContext hashes password with bounded concurrency respecting ctx.
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	return defaultPasswordHasher.Hash(ctx, password)
}

// HashPasswordWithParams validates password input and params, generates a random salt,
// and returns a versioned PHC-encoded Argon2id hash with bounded concurrency.
func HashPasswordWithParams(password string, params Argon2Params) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultArgon2WaitTimeout)
	defer cancel()
	return defaultPasswordHasher.hashWithParams(ctx, password, params)
}

// VerifyPassword verifies a plaintext password against a PHC-encoded Argon2id hash
// using validated parameter bounds, bounded concurrency, and constant-time comparison.
func VerifyPassword(password, encodedHash string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultArgon2WaitTimeout)
	defer cancel()
	return defaultPasswordHasher.Verify(ctx, password, encodedHash)
}

// VerifyPasswordContext verifies a plaintext password against a PHC-encoded Argon2id hash,
// failing closed with ErrAuthBusy if ctx expires before an Argon2id slot is available.
func VerifyPasswordContext(ctx context.Context, password, encodedHash string) (bool, error) {
	return defaultPasswordHasher.Verify(ctx, password, encodedHash)
}

// DummyPasswordHash returns a valid PHC-encoded Argon2id hash derived from random
// per-process entropy at startup so timing matches normal verification without matching any user input.
func DummyPasswordHash() string {
	return dummyArgon2idHash
}

var dummyArgon2idHash = func() string {
	p := DefaultArgon2Params()
	salt := make([]byte, p.SaltLen)
	secret := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		panic(fmt.Errorf("generate dummy salt: %w", err))
	}
	if _, err := rand.Read(secret); err != nil {
		panic(fmt.Errorf("generate dummy secret: %w", err))
	}
	derived := argon2.IDKey(secret, salt, p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		p.MemoryKiB,
		p.Time,
		p.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(derived),
	)
}()

func parsePHCArgon2id(encoded string) (Argon2Params, []byte, []byte, error) {
	if encoded == "" || len(encoded) > maxEncodedHashLen || strings.TrimSpace(encoded) != encoded {
		return Argon2Params{}, nil, nil, ErrInvalidPasswordHash
	}

	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" {
		return Argon2Params{}, nil, nil, ErrInvalidPasswordHash
	}
	if parts[1] != "argon2id" {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: unsupported algorithm", ErrInvalidPasswordHash)
	}

	if !strings.HasPrefix(parts[2], "v=") {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: missing version", ErrInvalidPasswordHash)
	}
	version, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil || version != argon2.Version {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: unsupported argon2 version", ErrInvalidPasswordHash)
	}

	paramParts := strings.Split(parts[3], ",")
	if len(paramParts) != 3 {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: malformed parameter segment", ErrInvalidPasswordHash)
	}

	var memVal, timeVal, threadVal uint64
	var seenM, seenT, seenP bool
	for _, item := range paramParts {
		kv := strings.SplitN(item, "=", 2)
		if len(kv) != 2 {
			return Argon2Params{}, nil, nil, fmt.Errorf("%w: malformed parameter key/value", ErrInvalidPasswordHash)
		}
		parsed, err := strconv.ParseUint(kv[1], 10, 32)
		if err != nil {
			return Argon2Params{}, nil, nil, fmt.Errorf("%w: invalid numeric parameter", ErrInvalidPasswordHash)
		}
		switch kv[0] {
		case "m":
			if seenM {
				return Argon2Params{}, nil, nil, ErrInvalidPasswordHash
			}
			memVal = parsed
			seenM = true
		case "t":
			if seenT {
				return Argon2Params{}, nil, nil, ErrInvalidPasswordHash
			}
			timeVal = parsed
			seenT = true
		case "p":
			if seenP {
				return Argon2Params{}, nil, nil, ErrInvalidPasswordHash
			}
			threadVal = parsed
			seenP = true
		default:
			return Argon2Params{}, nil, nil, fmt.Errorf("%w: unknown parameter %q", ErrInvalidPasswordHash, kv[0])
		}
	}
	if !seenM || !seenT || !seenP || threadVal > 255 {
		return Argon2Params{}, nil, nil, ErrInvalidPasswordHash
	}

	b64 := base64.RawStdEncoding.Strict()
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: invalid salt encoding", ErrInvalidPasswordHash)
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil {
		return Argon2Params{}, nil, nil, fmt.Errorf("%w: invalid hash encoding", ErrInvalidPasswordHash)
	}

	params := Argon2Params{
		Time:      uint32(timeVal),
		MemoryKiB: uint32(memVal),
		Threads:   uint8(threadVal),
		SaltLen:   len(salt),
		KeyLen:    uint32(len(key)),
	}
	if err := params.Validate(); err != nil {
		return Argon2Params{}, nil, nil, err
	}
	return params, salt, key, nil
}
