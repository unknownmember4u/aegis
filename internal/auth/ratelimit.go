package auth

import (
	"container/list"
	"crypto/sha256"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRateLimitIPMax is the default per-IP attempt burst inside IPWindow.
	DefaultRateLimitIPMax = 20
	// DefaultRateLimitIPWindow is the default refill/expiration window per IP.
	DefaultRateLimitIPWindow = 1 * time.Minute
	// DefaultRateLimitEmailMax is the default per-email attempt burst inside EmailWindow.
	DefaultRateLimitEmailMax = 5
	// DefaultRateLimitEmailWindow is the default refill/expiration window per normalized email.
	DefaultRateLimitEmailWindow = 5 * time.Minute
	// DefaultRateLimitMaxEntries is the default hard cap on tracked entries per table.
	DefaultRateLimitMaxEntries = 10_000

	maxRateLimitMaxEntries = 1_000_000
	rateLimitSweepInterval = 256
)

// RateLimiterConfig configures the in-memory authentication rate limiter.
//
// Operational limitation: this initial single-instance in-memory rate limiter
// resets on process restart and does not share state across multiple replicas.
type RateLimiterConfig struct {
	IPMaxAttempts    int
	IPWindow         time.Duration
	EmailMaxAttempts int
	EmailWindow      time.Duration
	MaxEntries       int
}

// DefaultRateLimiterConfig returns safe single-instance defaults for authentication throttling.
func DefaultRateLimiterConfig() RateLimiterConfig {
	return RateLimiterConfig{
		IPMaxAttempts:    DefaultRateLimitIPMax,
		IPWindow:         DefaultRateLimitIPWindow,
		EmailMaxAttempts: DefaultRateLimitEmailMax,
		EmailWindow:      DefaultRateLimitEmailWindow,
		MaxEntries:       DefaultRateLimitMaxEntries,
	}
}

// Validate checks that rate limiter limits, windows, and entry caps are valid.
func (c RateLimiterConfig) Validate() error {
	if c.IPMaxAttempts <= 0 || c.IPMaxAttempts > 10_000 {
		return fmt.Errorf("ip max attempts %d out of bounds [1,10000]", c.IPMaxAttempts)
	}
	if c.IPWindow < time.Second || c.IPWindow > 24*time.Hour {
		return fmt.Errorf("ip window %s out of bounds [1s,24h]", c.IPWindow)
	}
	if c.EmailMaxAttempts <= 0 || c.EmailMaxAttempts > 1_000 {
		return fmt.Errorf("email max attempts %d out of bounds [1,1000]", c.EmailMaxAttempts)
	}
	if c.EmailWindow < time.Second || c.EmailWindow > 24*time.Hour {
		return fmt.Errorf("email window %s out of bounds [1s,24h]", c.EmailWindow)
	}
	if c.MaxEntries <= 0 || c.MaxEntries > maxRateLimitMaxEntries {
		return fmt.Errorf("max entries %d out of bounds [1,%d]", c.MaxEntries, maxRateLimitMaxEntries)
	}
	return nil
}

// RateLimitDecision describes the result of an authentication rate-limit check.
type RateLimitDecision struct {
	Allowed    bool
	Scope      string
	RetryAfter time.Duration
}

// AuthRateLimiter enforces thread-safe, bounded-memory per-IP and per-email
// authentication rate limits for a single control-plane instance.
// State is stored in memory, resets on restart, and is not shared across instances.
type AuthRateLimiter struct {
	mu           sync.Mutex
	ipBuckets    *bucketTable
	emailBuckets *bucketTable
	now          func() time.Time
	ops          uint64
}

// NewAuthRateLimiter constructs an AuthRateLimiter from validated cfg.
func NewAuthRateLimiter(cfg RateLimiterConfig) (*AuthRateLimiter, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid rate limiter config: %w", err)
	}
	return &AuthRateLimiter{
		ipBuckets:    newBucketTable(cfg.IPMaxAttempts, cfg.IPWindow, cfg.MaxEntries),
		emailBuckets: newBucketTable(cfg.EmailMaxAttempts, cfg.EmailWindow, cfg.MaxEntries),
		now:          time.Now,
	}, nil
}

// Allow checks and consumes one attempt against both the remote IP bucket and
// (when email is provided) the normalized email bucket.
//
// remoteAddr must come from the network peer address (e.g., http.Request.RemoteAddr);
// arbitrary forwarding headers such as X-Forwarded-For must never be passed here.
func (l *AuthRateLimiter) Allow(remoteAddr, email string) RateLimitDecision {
	if l == nil {
		return RateLimitDecision{Allowed: false, Scope: "uninitialized", RetryAfter: time.Second}
	}

	ipKey := hashKey(ClientIPFromRemoteAddr(remoteAddr))
	hasEmail := strings.TrimSpace(email) != ""
	var emailKey [32]byte
	if hasEmail {
		emailKey = hashKey(normalizeRateLimitEmail(email))
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.ops++
	if l.ops%rateLimitSweepInterval == 0 {
		l.ipBuckets.purgeExpired(now)
		l.emailBuckets.purgeExpired(now)
	}

	// Check IP first so a single abusive IP cannot stuff the email table with junk keys.
	if allowed, retryAfter := l.ipBuckets.allow(ipKey, now); !allowed {
		return RateLimitDecision{
			Allowed:    false,
			Scope:      "ip",
			RetryAfter: retryAfter,
		}
	}

	if hasEmail {
		if allowed, retryAfter := l.emailBuckets.allow(emailKey, now); !allowed {
			return RateLimitDecision{
				Allowed:    false,
				Scope:      "email",
				RetryAfter: retryAfter,
			}
		}
	}

	return RateLimitDecision{Allowed: true}
}

// AllowIP checks and consumes one attempt against only the remote IP bucket.
func (l *AuthRateLimiter) AllowIP(remoteAddr string) RateLimitDecision {
	return l.Allow(remoteAddr, "")
}

// PurgeExpired removes stale fully-refilled entries from both IP and email tables.
func (l *AuthRateLimiter) PurgeExpired() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	return l.ipBuckets.purgeExpired(now) + l.emailBuckets.purgeExpired(now)
}

// Stats returns the current number of tracked IP and email entries (bounded by MaxEntries).
func (l *AuthRateLimiter) Stats() (ipEntries, emailEntries int) {
	if l == nil {
		return 0, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.ipBuckets.items), len(l.emailBuckets.items)
}

// ClientIPFromRemoteAddr extracts a canonical IP string directly from a socket
// remote address without trusting forwarding headers. Malformed addresses map
// to a fixed bucket key ("invalid") to prevent key-space growth.
func ClientIPFromRemoteAddr(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return "invalid"
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "invalid"
	}
	return addr.Unmap().WithZone("").String()
}

func normalizeRateLimitEmail(raw string) string {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if normalized == "" || len(normalized) > 254 {
		return "invalid"
	}
	return normalized
}

func hashKey(s string) [32]byte {
	return sha256.Sum256([]byte(s))
}

type bucketEntry struct {
	key        [32]byte
	tokens     float64
	lastUpdate time.Time
}

type bucketTable struct {
	maxAttempts  float64
	window       time.Duration
	refillPerSec float64
	maxEntries   int
	items        map[[32]byte]*list.Element
	lru          *list.List
}

func newBucketTable(maxAttempts int, window time.Duration, maxEntries int) *bucketTable {
	return &bucketTable{
		maxAttempts:  float64(maxAttempts),
		window:       window,
		refillPerSec: float64(maxAttempts) / window.Seconds(),
		maxEntries:   maxEntries,
		items:        make(map[[32]byte]*list.Element),
		lru:          list.New(),
	}
}

func (t *bucketTable) allow(key [32]byte, now time.Time) (bool, time.Duration) {
	if elem, ok := t.items[key]; ok {
		entry := elem.Value.(*bucketEntry)
		t.refill(entry, now)
		t.lru.MoveToFront(elem)
		return t.consume(entry)
	}

	if len(t.items) >= t.maxEntries {
		t.purgeExpired(now)
	}
	if len(t.items) >= t.maxEntries {
		if !t.evictUnblocked(now) {
			// Fail closed when table is saturated with actively blocked entries.
			return false, t.minRetryAfter(now)
		}
	}

	entry := &bucketEntry{
		key:        key,
		tokens:     t.maxAttempts,
		lastUpdate: now,
	}
	elem := t.lru.PushFront(entry)
	t.items[key] = elem
	return t.consume(entry)
}

func (t *bucketTable) peekTokens(entry *bucketEntry, now time.Time) float64 {
	if now.After(entry.lastUpdate) {
		elapsed := now.Sub(entry.lastUpdate).Seconds()
		return math.Min(t.maxAttempts, entry.tokens+elapsed*t.refillPerSec)
	}
	return entry.tokens
}

func (t *bucketTable) refill(entry *bucketEntry, now time.Time) {
	if now.After(entry.lastUpdate) {
		entry.tokens = t.peekTokens(entry, now)
		entry.lastUpdate = now
	}
}

func (t *bucketTable) consume(entry *bucketEntry) (bool, time.Duration) {
	if entry.tokens >= 1.0 {
		entry.tokens -= 1.0
		return true, 0
	}
	needed := 1.0 - entry.tokens
	waitSec := needed / t.refillPerSec
	retryAfter := time.Duration(math.Ceil(waitSec * float64(time.Second)))
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func (t *bucketTable) purgeExpired(now time.Time) int {
	removed := 0
	for elem := t.lru.Back(); elem != nil; {
		prev := elem.Prev()
		entry := elem.Value.(*bucketEntry)
		if now.Sub(entry.lastUpdate) >= t.window {
			t.lru.Remove(elem)
			delete(t.items, entry.key)
			removed++
		} else {
			// lru is ordered by most recently updated, so older tail entries have larger elapsed time;
			// once an entry is newer than t.window, earlier entries toward Front are also newer.
			break
		}
		elem = prev
	}
	return removed
}

// evictUnblocked removes the unblocked entry (tokens >= 1.0) with the highest
// remaining tokens (breaking ties toward oldest entry), protecting active lockouts
// and partially-exhausted entries. Returns false if every entry is actively blocked.
func (t *bucketTable) evictUnblocked(now time.Time) bool {
	var victim *list.Element
	bestTokens := -1.0
	for elem := t.lru.Back(); elem != nil; elem = elem.Prev() {
		entry := elem.Value.(*bucketEntry)
		tokens := t.peekTokens(entry, now)
		if tokens >= 1.0 && tokens > bestTokens {
			victim = elem
			bestTokens = tokens
		}
	}
	if victim == nil {
		return false
	}
	entry := victim.Value.(*bucketEntry)
	t.lru.Remove(victim)
	delete(t.items, entry.key)
	return true
}

func (t *bucketTable) minRetryAfter(now time.Time) time.Duration {
	minWait := t.window
	for elem := t.lru.Back(); elem != nil; elem = elem.Prev() {
		entry := elem.Value.(*bucketEntry)
		tokens := t.peekTokens(entry, now)
		if tokens < 1.0 {
			waitSec := (1.0 - tokens) / t.refillPerSec
			wait := time.Duration(math.Ceil(waitSec * float64(time.Second)))
			if wait < minWait {
				minWait = wait
			}
		}
	}
	if minWait < time.Second {
		return time.Second
	}
	return minWait
}
