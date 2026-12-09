package auth

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestRateLimiterConfigValidation(t *testing.T) {
	if err := DefaultRateLimiterConfig().Validate(); err != nil {
		t.Fatalf("DefaultRateLimiterConfig().Validate(): %v", err)
	}

	invalid := []RateLimiterConfig{
		{IPMaxAttempts: 0, IPWindow: time.Minute, EmailMaxAttempts: 5, EmailWindow: time.Minute, MaxEntries: 100},
		{IPMaxAttempts: 5, IPWindow: 0, EmailMaxAttempts: 5, EmailWindow: time.Minute, MaxEntries: 100},
		{IPMaxAttempts: 5, IPWindow: 500 * time.Millisecond, EmailMaxAttempts: 5, EmailWindow: time.Minute, MaxEntries: 100},
		{IPMaxAttempts: 5, IPWindow: time.Minute, EmailMaxAttempts: 0, EmailWindow: time.Minute, MaxEntries: 100},
		{IPMaxAttempts: 5, IPWindow: time.Minute, EmailMaxAttempts: 5, EmailWindow: -time.Second, MaxEntries: 100},
		{IPMaxAttempts: 5, IPWindow: time.Minute, EmailMaxAttempts: 5, EmailWindow: 500 * time.Millisecond, MaxEntries: 100},
		{IPMaxAttempts: 5, IPWindow: time.Minute, EmailMaxAttempts: 5, EmailWindow: time.Minute, MaxEntries: 0},
		{IPMaxAttempts: 5, IPWindow: time.Minute, EmailMaxAttempts: 5, EmailWindow: time.Minute, MaxEntries: maxRateLimitMaxEntries + 1},
	}
	for i, cfg := range invalid {
		if _, err := NewAuthRateLimiter(cfg); err == nil {
			t.Fatalf("case %d: expected validation error, got nil", i)
		}
	}
}

func TestAuthRateLimiterIPAndEmailLimitsAndRefill(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	rl, err := NewAuthRateLimiter(RateLimiterConfig{
		IPMaxAttempts:    4,
		IPWindow:         time.Minute,
		EmailMaxAttempts: 2,
		EmailWindow:      2 * time.Minute,
		MaxEntries:       50,
	})
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}
	rl.now = func() time.Time { return now }

	// Email limit (2) triggers across normalized casing variants from same IP.
	if d := rl.Allow("192.0.2.10:1234", "Admin@Example.COM"); !d.Allowed {
		t.Fatalf("1st attempt denied: %+v", d)
	}
	if d := rl.Allow("192.0.2.10:5678", "  admin@example.com "); !d.Allowed {
		t.Fatalf("2nd attempt denied: %+v", d)
	}
	d := rl.Allow("192.0.2.10:9999", "admin@example.com")
	if d.Allowed || d.Scope != "email" || d.RetryAfter <= 0 {
		t.Fatalf("3rd attempt = %+v, want denied by email scope with RetryAfter > 0", d)
	}

	// Distributed attack from a different IP against the same email is still blocked.
	d = rl.Allow("198.51.100.2:4444", "admin@example.com")
	if d.Allowed || d.Scope != "email" {
		t.Fatalf("distributed attempt = %+v, want denied by email scope", d)
	}

	// IP limit (4) triggers for 192.0.2.10 across different emails.
	if d := rl.Allow("192.0.2.10:1001", "other@example.com"); !d.Allowed {
		t.Fatalf("4th IP attempt denied: %+v", d)
	}
	d = rl.Allow("192.0.2.10:1002", "another@example.com")
	if d.Allowed || d.Scope != "ip" || d.RetryAfter <= 0 {
		t.Fatalf("5th IP attempt = %+v, want denied by ip scope", d)
	}

	// After advancing past both windows, tokens refill and stale entries purge.
	now = now.Add(3 * time.Minute)
	if d := rl.Allow("192.0.2.10:1003", "admin@example.com"); !d.Allowed {
		t.Fatalf("attempt after refill denied: %+v", d)
	}
}

func TestAuthRateLimiterBoundedMemoryAndLockoutPreservation(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	rl, err := NewAuthRateLimiter(RateLimiterConfig{
		IPMaxAttempts:    100,
		IPWindow:         time.Minute,
		EmailMaxAttempts: 2,
		EmailWindow:      5 * time.Minute,
		MaxEntries:       5,
	})
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}
	rl.now = func() time.Time { return now }

	// Exhaust attempts for target email from distinct IPs.
	for i := 0; i < 2; i++ {
		if d := rl.Allow(fmt.Sprintf("198.51.100.%d:1234", i+1), "victim@example.com"); !d.Allowed {
			t.Fatalf("setup attempt %d denied: %+v", i, d)
		}
	}
	if d := rl.Allow("198.51.100.99:1234", "victim@example.com"); d.Allowed || d.Scope != "email" {
		t.Fatalf("expected victim@example.com to be locked out, got %+v", d)
	}

	// Flood with 50 unique unblocked attacker emails/IPs within the same window.
	for i := 0; i < 50; i++ {
		now = now.Add(time.Millisecond)
		ip := fmt.Sprintf("203.0.113.%d:4321", (i%200)+1)
		_ = rl.Allow(ip, fmt.Sprintf("junk-%d@attacker.test", i))
	}

	ipCount, emailCount := rl.Stats()
	if ipCount > 5 || emailCount > 5 {
		t.Fatalf("entries exceeded MaxEntries=5: ip=%d email=%d", ipCount, emailCount)
	}

	// Victim lockout must still be preserved because unblocked entries are evicted first.
	if d := rl.Allow("198.51.100.100:1234", "victim@example.com"); d.Allowed || d.Scope != "email" {
		t.Fatalf("victim lockout was evicted by unblocked junk flood: %+v", d)
	}

	// After window passes, PurgeExpired clears stale entries.
	now = now.Add(6 * time.Minute)
	removed := rl.PurgeExpired()
	if removed == 0 {
		t.Fatal("expected PurgeExpired to remove stale entries")
	}
	ipCount, emailCount = rl.Stats()
	if ipCount != 0 || emailCount != 0 {
		t.Fatalf("expected empty tables after purge, got ip=%d email=%d", ipCount, emailCount)
	}
}

func TestAuthRateLimiterSaturatedBlockedTableFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	rl, err := NewAuthRateLimiter(RateLimiterConfig{
		IPMaxAttempts:    100,
		IPWindow:         time.Minute,
		EmailMaxAttempts: 2,
		EmailWindow:      5 * time.Minute,
		MaxEntries:       3,
	})
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}
	rl.now = func() time.Time { return now }

	// Fill all 3 email slots with actively blocked keys.
	targets := []string{"victim1@example.com", "victim2@example.com", "victim3@example.com"}
	for idx, email := range targets {
		ip := fmt.Sprintf("198.51.100.%d:1234", idx+1)
		for attempt := 0; attempt < 2; attempt++ {
			if d := rl.Allow(ip, email); !d.Allowed {
				t.Fatalf("setup %s attempt %d denied: %+v", email, attempt, d)
			}
		}
		if d := rl.Allow(ip, email); d.Allowed {
			t.Fatalf("expected %s to be blocked", email)
		}
	}

	// New unknown email while all slots are actively blocked must FAIL CLOSED and not evict victims.
	d := rl.Allow("203.0.113.50:9999", "overflow@attacker.test")
	if d.Allowed || d.Scope != "email" || d.RetryAfter < time.Second {
		t.Fatalf("saturated table admitted new key or missing RetryAfter: %+v", d)
	}
	_, emailCount := rl.Stats()
	if emailCount != 3 {
		t.Fatalf("emailCount = %d, want 3", emailCount)
	}
	for _, email := range targets {
		if d := rl.Allow("203.0.113.51:9999", email); d.Allowed {
			t.Fatalf("active lockout for %s was evicted during saturation", email)
		}
	}
}

func TestAuthRateLimiterProtectsNearExhaustedBucketOverFreshJunk(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	rl, err := NewAuthRateLimiter(RateLimiterConfig{
		IPMaxAttempts:    100,
		IPWindow:         time.Minute,
		EmailMaxAttempts: 5,
		EmailWindow:      5 * time.Minute,
		MaxEntries:       3,
	})
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}
	rl.now = func() time.Time { return now }

	// Victim burns 4 of 5 attempts (1 token left).
	for i := 0; i < 4; i++ {
		if d := rl.Allow("198.51.100.1:1234", "target@example.com"); !d.Allowed {
			t.Fatalf("target attempt %d denied: %+v", i, d)
		}
	}
	// Two 1-attempt junk keys fill capacity (4 tokens left each).
	_ = rl.Allow("198.51.100.2:1234", "junk1@example.com")
	_ = rl.Allow("198.51.100.3:1234", "junk2@example.com")

	// Third junk key triggers eviction of highest-token unblocked entry (a junk key), preserving target's 1-token state.
	_ = rl.Allow("198.51.100.4:1234", "junk3@example.com")

	if d := rl.Allow("198.51.100.5:1234", "target@example.com"); !d.Allowed {
		t.Fatalf("target's 5th allowed attempt failed: %+v", d)
	}
	if d := rl.Allow("198.51.100.6:1234", "target@example.com"); d.Allowed {
		t.Fatal("target's 6th attempt was allowed; partial depletion counter was evicted")
	}
}

func TestClientIPFromRemoteAddr(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"127.0.0.1:8080", "127.0.0.1"},
		{"[::1]:8080", "::1"},
		{"[::ffff:127.0.0.1]:9000", "127.0.0.1"},
		{"[fe80::1%eth0]:8080", "fe80::1"},
		{"192.0.2.55", "192.0.2.55"},
		{"", "invalid"},
		{"not-an-ip:8080", "invalid"},
		{"1.2.3.4, 5.6.7.8", "invalid"},
	}
	for _, tc := range cases {
		if got := ClientIPFromRemoteAddr(tc.in); got != tc.want {
			t.Errorf("ClientIPFromRemoteAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAuthRateLimiterConcurrency(t *testing.T) {
	rl, err := NewAuthRateLimiter(DefaultRateLimiterConfig())
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				_ = rl.Allow(fmt.Sprintf("127.0.0.%d:1000", (id%4)+1), fmt.Sprintf("user-%d@example.com", i%10))
			}
		}(g)
	}
	wg.Wait()
}
