package merkle

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/grapeid/sp-common/sign"
	"github.com/zeebo/blake3"
)

var testNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func testIdentity(t *testing.T) *sign.Identity {
	t.Helper()
	id, err := sign.LoadOrCreateIdentity(filepath.Join(t.TempDir(), "brr_identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// answerFor is the answer the registry sends: the proof for id's bucket at
// tree_seq seq, signed at issued, by signer.
func answerFor(t *testing.T, signer *sign.Identity, tree *Tree, id string, seq uint64, issued time.Time) []byte {
	t.Helper()
	p := proofFor(tree, id)
	p.TreeSeq = seq
	p.IssuedAt = issued.UTC().Format(time.RFC3339)
	return signAnswer(t, signer, p)
}

func signAnswer(t *testing.T, signer *sign.Identity, p BulkProof) []byte {
	t.Helper()
	payload, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"proof": json.RawMessage(payload), "brr_signature": signer.Sign(payload), "signed_by": signer.AID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func checkFor(brr *sign.Identity) Check {
	return Check{BRRAID: brr.AID, RegistryPrefix: testPrefix, Now: testNow}
}

func TestAFreshSignedProofIsAccepted(t *testing.T) {
	brr := testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	tree := NewTree([]string{a, sameBucketAs(t, a)})
	revoked, _, err := VerifyAnswer(answerFor(t, brr, tree, a, 2, testNow.Add(-time.Minute)), a, checkFor(brr))
	if err != nil || !revoked {
		t.Fatalf("an honest answer: revoked=%v err=%v", revoked, err)
	}
}

// A proof signed before a was revoked shows a absent. Replayed after the
// revocation, it is refused once it is past the maximum age, and, to a
// verifier that has seen the newer tree, at once.
func TestAReplayedStaleProofIsRefused(t *testing.T) {
	brr := testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	other := sameBucketAs(t, a)
	before := answerFor(t, brr, NewTree([]string{other}), a, 1, testNow.Add(-time.Hour))

	_, _, err := VerifyAnswer(before, a, checkFor(brr))
	if !errors.Is(err, ErrStale) {
		t.Fatalf("an hour-old proof from before the revocation was not refused as stale: %v", err)
	}

	recent := answerFor(t, brr, NewTree([]string{other}), a, 1, testNow.Add(-time.Minute))
	_, after, err := VerifyAnswer(answerFor(t, brr, NewTree([]string{other, a}), a, 2, testNow), a, checkFor(brr))
	if err != nil {
		t.Fatal(err)
	}
	c := checkFor(brr)
	c.Last = SeenOf(after)
	if _, _, err := VerifyAnswer(recent, a, c); !errors.Is(err, ErrStale) {
		t.Fatalf("a proof from an older tree than one already seen was not refused: %v", err)
	}
}

// Editing issued_at or tree_seq after signing breaks the signature: both are
// inside the signed bytes.
func TestTheProofsTimeAndSequenceAreSigned(t *testing.T) {
	brr := testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	old := answerFor(t, brr, NewTree([]string{sameBucketAs(t, a)}), a, 1, testNow.Add(-time.Hour))
	for name, edit := range map[string][2]string{
		"issued_at": {`"issued_at":"` + testNow.Add(-time.Hour).Format(time.RFC3339), `"issued_at":"` + testNow.Format(time.RFC3339)},
		"tree_seq":  {`"tree_seq":1`, `"tree_seq":9`},
	} {
		forged := strings.Replace(string(old), edit[0], edit[1], 1)
		if forged == string(old) {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if _, _, err := VerifyAnswer([]byte(forged), a, checkFor(brr)); err == nil {
			t.Fatalf("a proof with %s changed after signing was accepted", name)
		}
	}
}

func TestTwoTreesUnderOneSequenceAreRefused(t *testing.T) {
	brr := testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	other := sameBucketAs(t, a)
	_, first, err := VerifyAnswer(answerFor(t, brr, NewTree([]string{other}), a, 3, testNow), a, checkFor(brr))
	if err != nil {
		t.Fatal(err)
	}
	c := checkFor(brr)
	c.Last = SeenOf(first)
	if _, _, err := VerifyAnswer(answerFor(t, brr, NewTree([]string{other, a}), a, 3, testNow), a, c); err == nil {
		t.Fatal("a second tree under the same tree_seq was accepted")
	}
}

func TestAProofDatedAheadOfTheClockIsRefused(t *testing.T) {
	brr := testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	if _, _, err := VerifyAnswer(answerFor(t, brr, NewTree(nil), a, 0, testNow.Add(time.Hour)), a, checkFor(brr)); err == nil {
		t.Fatal("a proof dated an hour ahead was accepted")
	}
}

// The signer is the registry service the verifier already knows, never the
// one the answer names: anybody can sign a proof with their own key.
func TestAnAnswerSignedByAnotherKeyIsRefused(t *testing.T) {
	brr, impostor := testIdentity(t), testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	forged := answerFor(t, impostor, NewTree(nil), a, 99, testNow)
	if _, _, err := VerifyAnswer(forged, a, checkFor(brr)); err == nil {
		t.Fatal("an answer signed by another key, naming that key, was accepted")
	}
	// Naming the real service while signing with another key fails too.
	var ans map[string]any
	_ = json.Unmarshal(forged, &ans)
	ans["signed_by"] = brr.AID
	relabelled, _ := json.Marshal(ans)
	if _, _, err := VerifyAnswer(relabelled, a, checkFor(brr)); err == nil {
		t.Fatal("an answer naming the service but signed by another key was accepted")
	}
}

func TestAProofOfAnotherVersionIsRefused(t *testing.T) {
	brr := testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	p := proofFor(NewTree(nil), a)
	p.IssuedAt = testNow.Format(time.RFC3339)
	p.ProtocolVersion = "2.0"
	if _, _, err := VerifyAnswer(signAnswer(t, brr, p), a, checkFor(brr)); err == nil {
		t.Fatal("a proof of another protocol version was accepted")
	}
}

// A hash has one spelling, lower-case hex, so the signed bytes have one form.
func TestUpperCaseHexIsRefused(t *testing.T) {
	a := fmt.Sprintf("%064x", 7)
	p := proofFor(NewTree([]string{a}), a)
	if !VerifyBulkProof(p) {
		t.Fatal("honest proof refused")
	}
	for name, edit := range map[string]func(q *BulkProof){
		"merkle_root":  func(q *BulkProof) { q.MerkleRoot = strings.ToUpper(q.MerkleRoot) },
		"subtree_root": func(q *BulkProof) { q.SubtreeRoot = strings.ToUpper(q.SubtreeRoot) },
		"a sibling":    func(q *BulkProof) { q.Siblings[0] = strings.ToUpper(q.Siblings[0]) },
	} {
		q := p
		q.Siblings = append([]string{}, p.Siblings...)
		edit(&q)
		if VerifyBulkProof(q) {
			t.Errorf("%s in upper case was accepted", name)
		}
	}
	if _, err := decode32(strings.Repeat("AB", 32)); err == nil {
		t.Fatal("decode32 read upper-case hex")
	}
}

// Without a domain of its own, an inner node's preimage (left || right) is
// some identifier's leaf preimage whenever left begins "brr:leaf:", so one
// hash could be read as both. With "brr:node:" it cannot.
func TestAnInnerNodeCannotAliasALeaf(t *testing.T) {
	var left, right [32]byte
	copy(left[:], "brr:leaf:")
	for i := 9; i < 32; i++ {
		left[i] = 'x'
	}
	for i := range right {
		right[i] = 'y'
	}
	preimage := append(append([]byte{}, left[:]...), right[:]...)
	id := string(preimage[len("brr:leaf:"):])
	if nodeHash(left, right) == leafHash(id) {
		t.Fatal("an inner node hashes the same as a leaf")
	}
	if nodeHash(left, right) == blake3.Sum256(preimage) {
		t.Fatal("an inner node is hashed with no domain")
	}
}

func TestABucketHasOneSpelling(t *testing.T) {
	for _, ok := range []string{"0", "7", "127"} {
		if _, err := ParseBucket(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "128", "-1", "+1", "07", "1.0", " 1", strings.Repeat("a", 64)} {
		if _, err := ParseBucket(bad); err == nil {
			t.Errorf("%q read as a bucket", bad)
		}
	}
}

// The registry named in the signed proof must be the one the verifier asked
// about: a proof for another registry of the same service is refused.
func TestAnAnswerForAnotherRegistryIsRefused(t *testing.T) {
	brr := testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	p := proofFor(NewTree(nil), a)
	p.RegistryPrefix = "EOtherRegistry"
	p.IssuedAt = testNow.Format(time.RFC3339)
	if _, _, err := VerifyAnswer(signAnswer(t, brr, p), a, checkFor(brr)); !errors.Is(err, errWrongRegistry) {
		t.Fatalf("a proof for another registry gave %v", err)
	}
}

// The answer is about the verifier's own identifier, so a proof for another
// bucket cannot be used to answer for it.
func TestAnAnswerForAnotherBucketIsRefused(t *testing.T) {
	brr := testIdentity(t)
	a := fmt.Sprintf("%064x", 7)
	var other string
	for i := 0; ; i++ {
		other = fmt.Sprintf("c%063x", i)
		if BucketOf(other) != BucketOf(a) {
			break
		}
	}
	body := answerFor(t, brr, NewTree([]string{other}), other, 1, testNow)
	if _, _, err := VerifyAnswer(body, a, checkFor(brr)); !errors.Is(err, errWrongBucket) {
		t.Fatalf("a proof for another bucket gave %v", err)
	}
}
