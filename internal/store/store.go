package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store persists registry enrollments and blinded accumulator entries.
type Store struct {
	db *sql.DB
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	// The path ends up in a connection string, where '?' starts the options
	// and '#' is read as a fragment.
	if strings.ContainsAny(dir, "?#") {
		return nil, fmt.Errorf("the data directory %q contains '?' or '#', which cannot be used in it", dir)
	}
	// The pragmas are in the connection string so every pooled connection
	// gets them: run once with Exec, busy_timeout reached only one, and the
	// others failed at once with SQLITE_BUSY under concurrent writes.
	db, err := sql.Open("sqlite", filepath.Join(dir, "brr.db")+
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS registries (
    registry_prefix TEXT PRIMARY KEY,
    issuer_aid TEXT NOT NULL,
    issuer_pubkey_b64 TEXT NOT NULL,
    enrolled_at TEXT NOT NULL,
    last_sync_seq INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS accumulator_entries (
    registry_prefix TEXT NOT NULL,
    blinded_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    sequence_number INTEGER NOT NULL,
    inserted_at TEXT NOT NULL,
    PRIMARY KEY (registry_prefix, blinded_id)
);
CREATE TABLE IF NOT EXISTS anchor_log (
    anchor_id TEXT PRIMARY KEY,
    merkle_root TEXT NOT NULL,
    anchor_time TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    note TEXT
);
`)
	if err != nil {
		return err
	}
	// issuer_kel arrived with enrolments proven against the issuer's key event
	// log. A registry enrolled before has none, and is told apart by that.
	var has int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('registries') WHERE name='issuer_kel'`).Scan(&has); err != nil {
		return err
	}
	if has == 0 {
		if _, err := s.db.Exec(`ALTER TABLE registries ADD COLUMN issuer_kel TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	// tree_seq arrived with protocol 3.0: the count of events a registry has
	// accepted, signed into every bulk proof so a verifier can refuse one
	// older than the last it saw. It only ever goes up.
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('registries') WHERE name='tree_seq'`).Scan(&has); err != nil {
		return err
	}
	if has == 0 {
		if _, err := s.db.Exec(`ALTER TABLE registries ADD COLUMN tree_seq INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	// Protocol 3.0 takes no iss events: knowing every issued credential told
	// the registry how many shared each bucket, and so which credential a
	// bucket index named. Those already held are forgotten.
	res, err := s.db.Exec(`DELETE FROM accumulator_entries WHERE event_type <> 'revoked'`)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		// Deleted rows stay in free pages and the write-ahead log until
		// overwritten. Rebuild the file and empty the log once, so the
		// forgotten identifiers leave the disk.
		if _, err := s.db.Exec(`VACUUM`); err != nil {
			return err
		}
		if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return err
		}
	}
	return nil
}

type Registry struct {
	Prefix       string
	IssuerAID    string
	IssuerPubB64 string
	// IssuerKEL is the issuer's key event log the enrolment was proven with,
	// base64url. Empty for a registry enrolled before enrolments were proven.
	IssuerKEL   string
	LastSyncSeq int
	Status      string
}

// ErrChanged reports that a registry was enrolled, or its issuer changed,
// between reading it and writing it.
var ErrChanged = errors.New("the registry changed while enrolling")

// Enroll records a new registry. It never replaces one: an enrolled
// registry's issuer changes only through ReplaceIssuer.
func (s *Store) Enroll(prefix, issuerAID, issuerPubB64, issuerKEL string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(`
		INSERT INTO registries (registry_prefix, issuer_aid, issuer_pubkey_b64, issuer_kel, enrolled_at, status)
		VALUES (?, ?, ?, ?, ?, 'active')
		ON CONFLICT(registry_prefix) DO NOTHING`,
		prefix, issuerAID, issuerPubB64, issuerKEL, now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrChanged
	}
	return nil
}

// ReplaceIssuer moves a registry to a new issuer key and log, only if it still
// holds heldPubB64 and heldKEL, so two enrolments racing cannot both win. The
// log is compared as well as the key: two logs can name the same key, and the
// one a new log was checked against must be the one it replaces.
func (s *Store) ReplaceIssuer(prefix, heldPubB64, heldKEL, issuerAID, issuerPubB64, issuerKEL string) error {
	res, err := s.db.Exec(`
		UPDATE registries SET issuer_aid=?, issuer_pubkey_b64=?, issuer_kel=?, status='active'
		WHERE registry_prefix=? AND issuer_pubkey_b64=? AND issuer_kel=?`,
		issuerAID, issuerPubB64, issuerKEL, prefix, heldPubB64, heldKEL)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrChanged
	}
	return nil
}

func (s *Store) GetRegistry(prefix string) (*Registry, error) {
	var r Registry
	err := s.db.QueryRow(`
		SELECT registry_prefix, issuer_aid, issuer_pubkey_b64, issuer_kel, last_sync_seq, status
		FROM registries WHERE registry_prefix=?`, prefix).
		Scan(&r.Prefix, &r.IssuerAID, &r.IssuerPubB64, &r.IssuerKEL, &r.LastSyncSeq, &r.Status)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// Revoke records that blindedID is revoked in the registry. It is the only
// event the registry keeps: it is never told which credentials were issued,
// so it does not know how many share a bucket. tree_seq goes up only when the
// revoked set changes, so a revocation sent again (an issuer retrying, or
// somebody replaying a captured event) leaves the tree and its sequence as
// they were.
func (s *Store) Revoke(prefix, blindedID string, seq int) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`
		INSERT INTO accumulator_entries (registry_prefix, blinded_id, event_type, sequence_number, inserted_at)
		VALUES (?, ?, 'revoked', ?, ?)
		ON CONFLICT(registry_prefix, blinded_id) DO UPDATE SET
			event_type='revoked', sequence_number=excluded.sequence_number, inserted_at=excluded.inserted_at
		WHERE accumulator_entries.event_type <> 'revoked'`,
		prefix, blindedID, seq, now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	_, err = tx.Exec(`UPDATE registries SET last_sync_seq=? WHERE registry_prefix=? AND last_sync_seq < ?`,
		seq, prefix, seq)
	if err != nil {
		return err
	}
	// The tree moves on in the same transaction as the revocation, so a
	// proof never pairs a tree with another tree's sequence.
	_, err = tx.Exec(`UPDATE registries SET tree_seq = tree_seq + 1 WHERE registry_prefix=?`, prefix)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// RevokedSnapshot returns the revoked identifiers of a registry and its
// tree_seq, read in one transaction so the two belong to the same tree.
func (s *Store) RevokedSnapshot(prefix string) ([]string, uint64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var seq uint64
	if err := tx.QueryRow(`SELECT tree_seq FROM registries WHERE registry_prefix=?`, prefix).Scan(&seq); err != nil {
		return nil, 0, err
	}
	ids, err := revokedIDs(tx, prefix)
	if err != nil {
		return nil, 0, err
	}
	return ids, seq, tx.Commit()
}

func (s *Store) RevokedIDs(prefix string) ([]string, error) {
	return revokedIDs(s.db, prefix)
}

func revokedIDs(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, prefix string) ([]string, error) {
	rows, err := q.Query(`
		SELECT blinded_id FROM accumulator_entries
		WHERE registry_prefix=? AND event_type='revoked' ORDER BY blinded_id`, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) RecordAnchor(root string, enabled bool) error {
	id := fmt.Sprintf("anchor-%d", time.Now().UnixNano())
	note := "BLOCKED: blockchain anchoring disabled — local log only"
	if enabled {
		note = "BLOCKED: on-chain TX not implemented"
	}
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO anchor_log (anchor_id, merkle_root, anchor_time, enabled, note)
		VALUES (?, ?, ?, ?, ?)`,
		id, root, time.Now().UTC().Format(time.RFC3339), en, note)
	return err
}

func (s *Store) LatestAnchor() (map[string]interface{}, error) {
	var root, at string
	var enabled int
	var note string
	err := s.db.QueryRow(`
		SELECT merkle_root, anchor_time, enabled, note FROM anchor_log
		ORDER BY anchor_time DESC LIMIT 1`).Scan(&root, &at, &enabled, &note)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"merkle_root": root, "anchor_time": at,
		"anchoring_enabled": enabled == 1, "note": note,
	}, nil
}
