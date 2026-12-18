package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// A database written before enrolments were proven gains issuer_kel, and its
// registries read back with none, which is how they are told apart.
func TestARegistryEnrolledBeforeKeyLogsReadsAsUnproven(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "brr.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE registries (
		registry_prefix TEXT PRIMARY KEY, issuer_aid TEXT NOT NULL, issuer_pubkey_b64 TEXT NOT NULL,
		enrolled_at TEXT NOT NULL, last_sync_seq INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active');
		INSERT INTO registries VALUES ('EREG', 'EOLD', 'key', 'then', 0, 'active')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	reg, err := st.GetRegistry("EREG")
	if err != nil || reg == nil {
		t.Fatalf("the old registry did not read back: %v", err)
	}
	if reg.IssuerKEL != "" {
		t.Fatalf("an old registry read back with a key log: %q", reg.IssuerKEL)
	}
}

// An enrolled registry is never replaced by enrolling it again, and its issuer
// moves only from the key it holds.
func TestAnEnrolledRegistryIsNotOverwritten(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Enroll("EREG", "EALICE", "alice-key", "alice-kel"); err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("EREG", "EMALLORY", "mallory-key", "mallory-kel"); !errors.Is(err, ErrChanged) {
		t.Fatalf("a second enrolment gave %v", err)
	}
	if err := st.ReplaceIssuer("EREG", "not-the-held-key", "alice-kel", "EALICE", "new-key", "kel2"); !errors.Is(err, ErrChanged) {
		t.Fatalf("a replacement from a key not held gave %v", err)
	}
	// The same key with a log that is not the one held: whatever checked a
	// new log against the old one checked it against a log since replaced.
	if err := st.ReplaceIssuer("EREG", "alice-key", "a-log-since-replaced", "EALICE", "new-key", "kel2"); !errors.Is(err, ErrChanged) {
		t.Fatalf("a replacement from a log not held gave %v", err)
	}
	reg, _ := st.GetRegistry("EREG")
	if reg.IssuerAID != "EALICE" || reg.IssuerPubB64 != "alice-key" {
		t.Fatalf("the registry changed hands: %+v", reg)
	}
}

// tree_seq goes up with every accepted event, and is read with the revoked
// set it belongs to.
func TestTreeSeqGoesUpWithEveryEvent(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Enroll("EREG", "EISS", "key", "kel"); err != nil {
		t.Fatal(err)
	}
	var last uint64
	for i, ev := range []struct{ id, kind string }{{"a", "iss"}, {"a", "rev"}, {"b", "rev"}, {"b", "rev"}} {
		if err := st.InsertEvent("EREG", ev.id, ev.kind, i+1); err != nil {
			t.Fatal(err)
		}
		ids, seq, err := st.RevokedSnapshot("EREG")
		if err != nil {
			t.Fatal(err)
		}
		if seq != last+1 {
			t.Fatalf("after event %d tree_seq is %d, was %d", i+1, seq, last)
		}
		last = seq
		if i == 3 && len(ids) != 2 {
			t.Fatalf("revoked %v", ids)
		}
	}
}
