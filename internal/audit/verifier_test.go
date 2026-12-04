package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

func makeValidEntry(t *testing.T, prevHash []byte, idx int) EntrySnapshot {
	t.Helper()
	id := uuid.New()
	now := time.Date(2026, 12, 4, 10, idx, 0, 0, time.UTC)
	payload := fmt.Sprintf(`["%s","%s","env","user","test.event","env","1","success",null,{},"%s"]`,
		id.String(),
		now.Format(time.RFC3339),
		hex.EncodeToString(prevHash),
	)
	sum := sha256.Sum256([]byte(payload))
	return EntrySnapshot{
		ID:               id,
		OccurredAt:       now,
		PreviousHash:     append([]byte(nil), prevHash...),
		EntryHash:        sum[:],
		CanonicalPayload: payload,
	}
}

func makeChain(t *testing.T, n int) ([]EntrySnapshot, []ChainHeadSnapshot) {
	t.Helper()
	entries := make([]EntrySnapshot, 0, n)
	prev := make([]byte, 32)
	for i := 0; i < n; i++ {
		e := makeValidEntry(t, prev, i)
		entries = append(entries, e)
		prev = e.EntryHash
	}
	var head ChainHeadSnapshot
	head.Singleton = true
	if n > 0 {
		lastID := entries[n-1].ID
		head.LastEntryID = &lastID
		head.LastHash = append([]byte(nil), entries[n-1].EntryHash...)
	}
	return entries, []ChainHeadSnapshot{head}
}

func TestVerifySnapshot_ValidChains(t *testing.T) {
	now := time.Now().UTC()

	t.Run("empty chain", func(t *testing.T) {
		entries, heads := makeChain(t, 0)
		rep := VerifySnapshot(entries, heads, now)
		if !rep.Valid {
			t.Fatalf("expected valid empty chain, got findings: %+v", rep.Findings)
		}
		if rep.TotalEntries != 0 || !rep.ChainHeadPresent || !rep.ChainHeadValid {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("one-entry chain", func(t *testing.T) {
		entries, heads := makeChain(t, 1)
		rep := VerifySnapshot(entries, heads, now)
		if !rep.Valid {
			t.Fatalf("expected valid 1-entry chain, got findings: %+v", rep.Findings)
		}
		if rep.GenesisCount != 1 || rep.LinkedEntryCount != 1 || rep.ValidHashes != 1 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("two-entry chain", func(t *testing.T) {
		entries, heads := makeChain(t, 2)
		rep := VerifySnapshot(entries, heads, now)
		if !rep.Valid {
			t.Fatalf("expected valid 2-entry chain, got findings: %+v", rep.Findings)
		}
		if rep.GenesisCount != 1 || rep.LinkedEntryCount != 2 || rep.ValidHashes != 2 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("valid longer chain", func(t *testing.T) {
		entries, heads := makeChain(t, 7)
		rep := VerifySnapshot(entries, heads, now)
		if !rep.Valid {
			t.Fatalf("expected valid 7-entry chain, got findings: %+v", rep.Findings)
		}
		if rep.GenesisCount != 1 || rep.LinkedEntryCount != 7 || rep.ValidHashes != 7 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})
}

func TestVerifySnapshot_CorruptionDetection(t *testing.T) {
	now := time.Now().UTC()

	t.Run("modified payload", func(t *testing.T) {
		entries, heads := makeChain(t, 3)
		entries[1].CanonicalPayload = `["tampered"]`
		rep := VerifySnapshot(entries, heads, now)
		if rep.Valid || rep.InvalidHashes != 1 {
			t.Fatalf("expected InvalidHashes=1 and Valid=false, got %+v", rep)
		}
	})

	t.Run("invalid hash", func(t *testing.T) {
		entries, heads := makeChain(t, 2)
		entries[1].EntryHash[0] ^= 0xff
		rep := VerifySnapshot(entries, heads, now)
		if rep.Valid || rep.InvalidHashes != 1 || rep.ChainHeadValid {
			t.Fatalf("expected InvalidHashes=1 and invalid chain head, got %+v", rep)
		}
	})

	t.Run("broken predecessor", func(t *testing.T) {
		entries, heads := makeChain(t, 3)
		entries[2].PreviousHash[0] ^= 0xff
		sum := sha256.Sum256([]byte(entries[2].CanonicalPayload))
		entries[2].EntryHash = sum[:]
		rep := VerifySnapshot(entries, heads, now)
		if rep.Valid || rep.MissingPredecessors != 1 || rep.DisconnectedEntries != 1 {
			t.Fatalf("expected MissingPredecessors=1 and DisconnectedEntries=1, got %+v", rep)
		}
	})

	t.Run("multiple genesis entries", func(t *testing.T) {
		entries, heads := makeChain(t, 2)
		secondGenesis := makeValidEntry(t, make([]byte, 32), 99)
		entries = append(entries, secondGenesis)
		rep := VerifySnapshot(entries, heads, now)
		if rep.Valid || rep.GenesisCount != 2 {
			t.Fatalf("expected GenesisCount=2 and Valid=false, got %+v", rep)
		}
	})

	t.Run("disconnected entry", func(t *testing.T) {
		entries, heads := makeChain(t, 2)
		unknownPrev := sha256.Sum256([]byte("ghost"))
		orphan := makeValidEntry(t, unknownPrev[:], 50)
		entries = append(entries, orphan)
		rep := VerifySnapshot(entries, heads, now)
		if rep.Valid || rep.DisconnectedEntries != 1 || rep.MissingPredecessors != 1 {
			t.Fatalf("expected DisconnectedEntries=1 and MissingPredecessors=1, got %+v", rep)
		}
	})

	t.Run("duplicate branch", func(t *testing.T) {
		entries, heads := makeChain(t, 2)
		fork := makeValidEntry(t, entries[0].EntryHash, 42)
		entries = append(entries, fork)
		rep := VerifySnapshot(entries, heads, now)
		if rep.Valid || rep.DuplicateLinks != 1 || rep.DisconnectedEntries != 2 {
			t.Fatalf("expected DuplicateLinks=1 and DisconnectedEntries=2, got %+v", rep)
		}
	})

	t.Run("incorrect chain head", func(t *testing.T) {
		entries, heads := makeChain(t, 3)
		wrongID := entries[0].ID
		heads[0].LastEntryID = &wrongID
		heads[0].LastHash = append([]byte(nil), entries[0].EntryHash...)
		rep := VerifySnapshot(entries, heads, now)
		if rep.Valid || !rep.ChainHeadPresent || rep.ChainHeadValid {
			t.Fatalf("expected ChainHeadPresent=true, ChainHeadValid=false, got %+v", rep)
		}
	})

	t.Run("missing chain head", func(t *testing.T) {
		entries, _ := makeChain(t, 2)
		rep := VerifySnapshot(entries, nil, now)
		if rep.Valid || rep.ChainHeadPresent || rep.ChainHeadValid {
			t.Fatalf("expected ChainHeadPresent=false, ChainHeadValid=false, got %+v", rep)
		}
	})

	t.Run("malformed empty chain with non-null head", func(t *testing.T) {
		id := uuid.New()
		heads := []ChainHeadSnapshot{{
			Singleton:   true,
			LastEntryID: &id,
			LastHash:    make([]byte, 32),
		}}
		rep := VerifySnapshot(nil, heads, now)
		if rep.Valid || rep.ChainHeadValid {
			t.Fatalf("expected invalid malformed empty chain, got %+v", rep)
		}
	})
}
