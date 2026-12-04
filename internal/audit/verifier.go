package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const sha256Size = 32

var zeroHash = [sha256Size]byte{}

// Finding describes a specific integrity or topology anomaly discovered during verification.
type Finding struct {
	Code    string     `json:"code"`
	Message string     `json:"message"`
	EntryID *uuid.UUID `json:"entry_id"`
}

// Report summarizes the read-only verification of the AEGIS audit hash chain.
type Report struct {
	Valid               bool       `json:"valid"`
	TotalEntries        int        `json:"total_entries"`
	ValidHashes         int        `json:"valid_hashes"`
	InvalidHashes       int        `json:"invalid_hashes"`
	GenesisCount        int        `json:"genesis_count"`
	LinkedEntryCount    int        `json:"linked_entry_count"`
	DisconnectedEntries int        `json:"disconnected_entries"`
	DuplicateLinks      int        `json:"duplicate_links"`
	MissingPredecessors int        `json:"missing_predecessors"`
	ChainHeadPresent    bool       `json:"chain_head_present"`
	ChainHeadValid      bool       `json:"chain_head_valid"`
	ChainHeadEntryID    *uuid.UUID `json:"chain_head_entry_id"`
	ChainHeadHash       *string    `json:"chain_head_hash"`
	Findings            []Finding  `json:"findings"`
	VerifiedAt          time.Time  `json:"verified_at"`
}

// EntrySnapshot holds the stored fields and PostgreSQL-canonicalized payload text for one audit entry.
//
// Trust boundary: PostgreSQL generates CanonicalPayload via jsonb_build_array(...)::TEXT
// from the persisted columns so Go verifies SHA-256 against the exact canonical JSONB byte
// representation produced by PostgreSQL's trigger without assuming Go encoding/json equivalence.
type EntrySnapshot struct {
	ID               uuid.UUID
	OccurredAt       time.Time
	PreviousHash     []byte
	EntryHash        []byte
	CanonicalPayload string
}

// ChainHeadSnapshot holds the persisted singleton row from audit_chain_head_status.
type ChainHeadSnapshot struct {
	Singleton   bool
	LastEntryID *uuid.UUID
	LastHash    []byte
	UpdatedAt   time.Time
}

// VerifyChain performs a read-only audit chain verification against PostgreSQL.
// It uses a READ ONLY REPEATABLE READ transaction to inspect entries and the chain head
// at a single consistent snapshot without ever modifying audit records.
func VerifyChain(ctx context.Context, db *sql.DB) (Report, error) {
	if db == nil {
		return Report{}, errors.New("audit verifier requires non-nil database handle")
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{
		ReadOnly:  true,
		Isolation: sql.LevelRepeatableRead,
	})
	if err != nil {
		return Report{}, fmt.Errorf("begin read-only verification transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	entries, err := loadEntries(ctx, tx)
	if err != nil {
		return Report{}, err
	}

	heads, err := loadChainHeads(ctx, tx)
	if err != nil {
		return Report{}, err
	}

	if err := tx.Commit(); err != nil {
		return Report{}, fmt.Errorf("commit read-only verification transaction: %w", err)
	}

	return VerifySnapshot(entries, heads, time.Now().UTC()), nil
}

func loadEntries(ctx context.Context, tx *sql.Tx) ([]EntrySnapshot, error) {
	const query = `
		SELECT
			id,
			occurred_at,
			previous_hash,
			entry_hash,
			jsonb_build_array(
				id,
				occurred_at,
				environment_id,
				actor_user_id,
				event_type,
				target_type,
				target_id,
				outcome,
				correlation_id,
				details,
				encode(previous_hash, 'hex')
			)::TEXT AS canonical_payload
		FROM audit_entries
		ORDER BY occurred_at ASC, id ASC
	`

	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("query audit entries: %w", err)
	}
	defer rows.Close()

	var entries []EntrySnapshot
	for rows.Next() {
		var e EntrySnapshot
		if err := rows.Scan(
			&e.ID,
			&e.OccurredAt,
			&e.PreviousHash,
			&e.EntryHash,
			&e.CanonicalPayload,
		); err != nil {
			return nil, fmt.Errorf("scan audit entry: %w", err)
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit entries: %w", err)
	}
	return entries, nil
}

func loadChainHeads(ctx context.Context, tx *sql.Tx) ([]ChainHeadSnapshot, error) {
	const query = `
		SELECT singleton, last_entry_id, last_hash, updated_at
		FROM audit_chain_head_status
	`

	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("query audit chain head: %w", err)
	}
	defer rows.Close()

	var heads []ChainHeadSnapshot
	for rows.Next() {
		var h ChainHeadSnapshot
		var lastEntryID uuid.NullUUID
		if err := rows.Scan(&h.Singleton, &lastEntryID, &h.LastHash, &h.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan audit chain head: %w", err)
		}
		if lastEntryID.Valid {
			id := lastEntryID.UUID
			h.LastEntryID = &id
		}
		heads = append(heads, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit chain head: %w", err)
	}
	return heads, nil
}

// VerifySnapshot verifies cryptographic hashes, chain continuity, branching, and chain-head
// consistency over an in-memory snapshot of audit entries and chain heads.
func VerifySnapshot(entries []EntrySnapshot, heads []ChainHeadSnapshot, verifiedAt time.Time) Report {
	report := Report{
		TotalEntries: len(entries),
		Findings:     make([]Finding, 0),
		VerifiedAt:   verifiedAt.UTC(),
	}

	entryByHash := make(map[[sha256Size]byte]EntrySnapshot, len(entries))
	childrenByPrev := make(map[[sha256Size]byte][]EntrySnapshot, len(entries))
	var genesisEntries []EntrySnapshot

	for _, entry := range entries {
		entryID := entry.ID
		if len(entry.EntryHash) != sha256Size {
			report.InvalidHashes++
			report.Findings = append(report.Findings, Finding{
				Code:    "invalid_entry_hash_length",
				Message: fmt.Sprintf("entry hash must be 32 bytes, got %d", len(entry.EntryHash)),
				EntryID: &entryID,
			})
		} else {
			sum := sha256.Sum256([]byte(entry.CanonicalPayload))
			if bytes.Equal(sum[:], entry.EntryHash) {
				report.ValidHashes++
			} else {
				report.InvalidHashes++
				report.Findings = append(report.Findings, Finding{
					Code:    "hash_mismatch",
					Message: "stored entry_hash does not match SHA-256 of canonical payload",
					EntryID: &entryID,
				})
			}

			var eh [sha256Size]byte
			copy(eh[:], entry.EntryHash)
			if existing, exists := entryByHash[eh]; exists {
				report.DuplicateLinks++
				report.Findings = append(report.Findings, Finding{
					Code:    "duplicate_entry_hash",
					Message: fmt.Sprintf("entry shares duplicate entry_hash with %s", existing.ID),
					EntryID: &entryID,
				})
			} else {
				entryByHash[eh] = entry
			}
		}

		if len(entry.PreviousHash) != sha256Size {
			report.MissingPredecessors++
			report.Findings = append(report.Findings, Finding{
				Code:    "invalid_previous_hash_length",
				Message: fmt.Sprintf("previous hash must be 32 bytes, got %d", len(entry.PreviousHash)),
				EntryID: &entryID,
			})
			continue
		}

		var ph [sha256Size]byte
		copy(ph[:], entry.PreviousHash)
		if ph == zeroHash {
			report.GenesisCount++
			genesisEntries = append(genesisEntries, entry)
		} else {
			childrenByPrev[ph] = append(childrenByPrev[ph], entry)
		}
	}

	if report.TotalEntries > 0 && report.GenesisCount == 0 {
		report.Findings = append(report.Findings, Finding{
			Code:    "missing_genesis",
			Message: "non-empty audit chain has no genesis entry with zero previous_hash",
		})
	} else if report.GenesisCount > 1 {
		for _, g := range genesisEntries[1:] {
			id := g.ID
			report.Findings = append(report.Findings, Finding{
				Code:    "multiple_genesis",
				Message: "multiple genesis entries with zero previous_hash detected",
				EntryID: &id,
			})
		}
	}

	for prevHash, children := range childrenByPrev {
		if _, ok := entryByHash[prevHash]; !ok {
			for _, child := range children {
				id := child.ID
				report.MissingPredecessors++
				report.Findings = append(report.Findings, Finding{
					Code:    "missing_predecessor",
					Message: "entry references a previous_hash that does not exist in audit_entries",
					EntryID: &id,
				})
			}
		}
		if len(children) > 1 {
			report.DuplicateLinks += len(children) - 1
			for _, child := range children[1:] {
				id := child.ID
				report.Findings = append(report.Findings, Finding{
					Code:    "duplicate_branch",
					Message: "multiple audit entries reference the same previous_hash",
					EntryID: &id,
				})
			}
		}
	}

	var terminal *EntrySnapshot
	visited := make(map[uuid.UUID]bool, len(entries))
	if report.GenesisCount == 1 && len(genesisEntries[0].EntryHash) == sha256Size {
		curr := genesisEntries[0]
		for {
			if visited[curr.ID] {
				id := curr.ID
				report.Findings = append(report.Findings, Finding{
					Code:    "cycle_detected",
					Message: "cycle detected in audit hash chain",
					EntryID: &id,
				})
				break
			}
			visited[curr.ID] = true
			report.LinkedEntryCount++
			c := curr
			terminal = &c

			if len(curr.EntryHash) != sha256Size {
				break
			}
			var eh [sha256Size]byte
			copy(eh[:], curr.EntryHash)
			children := childrenByPrev[eh]
			if len(children) != 1 {
				break
			}
			curr = children[0]
		}
	}

	report.DisconnectedEntries = report.TotalEntries - report.LinkedEntryCount
	if report.DisconnectedEntries > 0 {
		for _, entry := range entries {
			if !visited[entry.ID] {
				id := entry.ID
				report.Findings = append(report.Findings, Finding{
					Code:    "disconnected_entry",
					Message: "entry is not reachable along a single valid chain from genesis",
					EntryID: &id,
				})
			}
		}
	}

	verifyChainHeads(&report, heads, terminal)

	hasValidGenesis := (report.TotalEntries == 0 && report.GenesisCount == 0) ||
		(report.TotalEntries > 0 && report.GenesisCount == 1)

	report.Valid = report.InvalidHashes == 0 &&
		report.MissingPredecessors == 0 &&
		report.DuplicateLinks == 0 &&
		report.DisconnectedEntries == 0 &&
		report.ChainHeadPresent &&
		report.ChainHeadValid &&
		hasValidGenesis &&
		len(report.Findings) == 0

	return report
}

func verifyChainHeads(report *Report, heads []ChainHeadSnapshot, terminal *EntrySnapshot) {
	if len(heads) == 0 {
		report.ChainHeadPresent = false
		report.ChainHeadValid = false
		report.Findings = append(report.Findings, Finding{
			Code:    "missing_chain_head",
			Message: "audit_chain_heads row is missing",
		})
		return
	}
	if len(heads) > 1 {
		report.ChainHeadPresent = true
		report.ChainHeadValid = false
		report.Findings = append(report.Findings, Finding{
			Code:    "multiple_chain_heads",
			Message: fmt.Sprintf("expected 1 chain head row, found %d", len(heads)),
		})
		return
	}

	head := heads[0]
	report.ChainHeadPresent = true
	if head.LastEntryID != nil {
		id := *head.LastEntryID
		report.ChainHeadEntryID = &id
	}
	if len(head.LastHash) > 0 {
		encoded := hex.EncodeToString(head.LastHash)
		report.ChainHeadHash = &encoded
	}

	if report.TotalEntries == 0 {
		if head.LastEntryID == nil && len(head.LastHash) == 0 {
			report.ChainHeadValid = true
			return
		}
		report.ChainHeadValid = false
		report.Findings = append(report.Findings, Finding{
			Code:    "chain_head_non_empty_for_empty_chain",
			Message: "chain head points to an entry even though audit_entries is empty",
		})
		return
	}

	if terminal == nil || report.DisconnectedEntries > 0 || report.DuplicateLinks > 0 || report.MissingPredecessors > 0 {
		report.ChainHeadValid = false
		report.Findings = append(report.Findings, Finding{
			Code:    "chain_head_unverifiable",
			Message: "cannot validate chain head against a broken or disconnected chain",
		})
		return
	}

	if head.LastEntryID == nil || len(head.LastHash) != sha256Size {
		report.ChainHeadValid = false
		report.Findings = append(report.Findings, Finding{
			Code:    "chain_head_incomplete",
			Message: "chain head is missing last_entry_id or valid 32-byte last_hash",
		})
		return
	}

	if *head.LastEntryID != terminal.ID || !bytes.Equal(head.LastHash, terminal.EntryHash) {
		report.ChainHeadValid = false
		id := terminal.ID
		report.Findings = append(report.Findings, Finding{
			Code:    "chain_head_mismatch",
			Message: fmt.Sprintf("chain head points to (%s) instead of terminal entry (%s)", head.LastEntryID.String(), terminal.ID.String()),
			EntryID: &id,
		})
		return
	}

	report.ChainHeadValid = true
}
