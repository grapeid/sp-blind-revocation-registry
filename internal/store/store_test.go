package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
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

// tree_seq goes up when the revoked set changes, and only then: the same
// revocation sent again, or replayed, leaves it as it was.
func TestTreeSeqGoesUpOnlyWhenTheRevokedSetChanges(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Enroll("EREG", "EISS", "key", "kel"); err != nil {
		t.Fatal(err)
	}
	for i, step := range []struct {
		id   string
		want uint64
	}{{"a", 1}, {"a", 1}, {"b", 2}, {"b", 2}, {"a", 2}} {
		if err := st.Revoke("EREG", step.id, i+1); err != nil {
			t.Fatal(err)
		}
		ids, seq, err := st.RevokedSnapshot("EREG")
		if err != nil {
			t.Fatal(err)
		}
		if seq != step.want {
			t.Fatalf("after revoking %s (step %d) tree_seq is %d, want %d", step.id, i+1, seq, step.want)
		}
		if i == 4 && len(ids) != 2 {
			t.Fatalf("revoked %v", ids)
		}
	}
}

// Writers on separate pooled connections wait for each other instead of
// failing with SQLITE_BUSY.
func TestConcurrentRevocationsAllLand(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Enroll("EREG", "EISS", "key", "kel"); err != nil {
		t.Fatal(err)
	}
	const n = 64
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) { errs <- st.Revoke("EREG", fmt.Sprintf("%064x", i), i+1) }(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	ids, seq, err := st.RevokedSnapshot("EREG")
	if err != nil || len(ids) != n || seq != n {
		t.Fatalf("revoked %d, tree_seq %d, err %v", len(ids), seq, err)
	}
}

// A database written before 3.0 forgets the issued credentials it held, and
// they leave the files on disk.
func TestIssuedEntriesAreForgottenOnUpgrade(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("EREG", "EISS", "key", "kel"); err != nil {
		t.Fatal(err)
	}
	const marker = "issued-id-that-must-leave-the-disk-0123456789abcdef"
	if _, err := st.db.Exec(`INSERT INTO accumulator_entries VALUES ('EREG', ?, 'issued', 1, 'then')`, marker); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM accumulator_entries`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d entries left, err %v", n, err)
	}
	st.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "brr.db*"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(marker)) {
			t.Fatalf("the forgotten identifier is still in %s", filepath.Base(f))
		}
	}
}

// A stray issued row, left by anything, does not swallow a revocation.
func TestARevocationReplacesAStrayIssuedRow(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Enroll("EREG", "EISS", "key", "kel"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO accumulator_entries VALUES ('EREG', 'a', 'issued', 1, 'then')`); err != nil {
		t.Fatal(err)
	}
	if err := st.Revoke("EREG", "a", 2); err != nil {
		t.Fatal(err)
	}
	ids, seq, err := st.RevokedSnapshot("EREG")
	if err != nil || len(ids) != 1 || ids[0] != "a" || seq != 1 {
		t.Fatalf("revoked %v, tree_seq %d, err %v", ids, seq, err)
	}
}

func TestADataDirectoryWithAQueryCharacterIsRefused(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "a?mode=ro")); err == nil {
		t.Fatal("a data directory containing '?' was opened")
	}
}
