package merkle

import (
	"fmt"
	"testing"
)

const testPrefix = "ERegTest"

// proofFor is the proof the server sends for id's bucket, with the registry
// prefix filled in.
func proofFor(tree *Tree, id string) BulkProof {
	p := tree.BulkProofForBucket(BucketOf(id))
	p.RegistryPrefix = testPrefix
	return p
}

// sharedLeafPair finds two distinct 64-hex identifiers with the same 32-bit
// leaf index, deterministically. By the birthday bound this takes on the
// order of 2^16 hashes.
func sharedLeafPair(t *testing.T) (string, string) {
	t.Helper()
	seen := map[uint64]string{}
	for i := 0; i < 1<<22; i++ {
		id := fmt.Sprintf("%064x", i)
		idx := leafIndex(id)
		if other, ok := seen[idx]; ok {
			return other, id
		}
		seen[idx] = id
	}
	t.Fatal("no identifiers sharing a leaf index found")
	return "", ""
}

// sameBucketAs finds an identifier, other than those given, in the same
// bucket as id. One in 128 identifiers qualifies.
func sameBucketAs(t *testing.T, id string, not ...string) string {
	t.Helper()
	want := bucketIndex(leafIndex(id))
	skip := map[string]bool{id: true}
	for _, n := range not {
		skip[n] = true
	}
	for i := 0; i < 1<<16; i++ {
		c := fmt.Sprintf("b%063x", i)
		if !skip[c] && bucketIndex(leafIndex(c)) == want {
			return c
		}
	}
	t.Fatal("no identifier in the same bucket found")
	return ""
}

func TestTwoIdsSharingALeafAreBothRevoked(t *testing.T) {
	a, b := sharedLeafPair(t)
	if leafIndex(a) != leafIndex(b) {
		t.Fatal("helper returned identifiers with different indexes")
	}
	tree := NewTree([]string{a, b})
	for _, id := range []string{a, b} {
		proof := proofFor(tree, id)
		revoked, err := RevokedByProof(id, testPrefix, proof)
		if err != nil {
			t.Fatalf("%s: proof refused: %v", id, err)
		}
		if !revoked {
			t.Fatalf("%s was revoked but its proof says it is not (revoked_ids %v)", id, proof.RevokedIDs)
		}
	}
	if tree.Root() == NewTree([]string{a}).Root() || tree.Root() == NewTree([]string{b}).Root() {
		t.Fatal("root does not commit to both identifiers at the shared leaf")
	}
}

func TestSharedLeafRootIgnoresOrderAndRepeats(t *testing.T) {
	a, b := sharedLeafPair(t)
	want := NewTree([]string{a, b}).Root()
	for _, in := range [][]string{{b, a}, {a, b, a}, {b, b, a, a}} {
		if got := NewTree(in).Root(); got != want {
			t.Fatalf("root for %v differs from root for {a, b}", in)
		}
	}
}

// A leaf holding one identifier hashes as leafHash does. The root is the
// protocol 3.0 vector: inner nodes carry the "brr:node:" domain.
func TestSingleIdLeavesKeepTheirRoot(t *testing.T) {
	ids := []string{
		"a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456",
		"fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321",
	}
	tree := NewTree(ids)
	if got := encode32(tree.Root()); got != "3fd23c72d5ea695a9644a5adbb6453cb8aba77fb4c47b36eafa7a47c4d4e2b88" {
		t.Fatalf("root changed: %s", got)
	}
	for _, id := range ids {
		if !VerifyBulkProof(proofFor(tree, id)) {
			t.Fatalf("proof for %s does not verify", id)
		}
	}
	if leafSetHash(ids[:1]) != leafHash(ids[0]) {
		t.Fatal("a one-identifier leaf no longer hashes as leafHash")
	}
}

// The set encoding cannot be confused with one identifier or regrouped.
func TestLeafSetHashIsUnambiguous(t *testing.T) {
	a, b := sharedLeafPair(t)
	set := leafSetHash([]string{a, b})
	if set == leafHash(a+b) || set == leafHash(a) || set == leafHash(b) {
		t.Fatal("a two-identifier leaf hashes like a one-identifier leaf")
	}
	if leafSetHash([]string{"ab", "c"}) == leafSetHash([]string{"a", "bc"}) {
		t.Fatal("regrouping the same bytes gives the same leaf")
	}
}

// Non-membership stays sound: a proof cannot drop, add, reorder or move an
// identifier, or come from another bucket, and still be accepted.
func TestBulkProofRefusesTampering(t *testing.T) {
	a, b := sharedLeafPair(t)
	c := sameBucketAs(t, a, b)
	tree := NewTree([]string{a, b, c})
	good := proofFor(tree, a)
	if !VerifyBulkProof(good) {
		t.Fatal("honest proof refused")
	}
	if len(good.RevokedIDs) != 3 || len(good.Siblings) != BucketDepth {
		t.Fatalf("proof carries %d ids and %d siblings", len(good.RevokedIDs), len(good.Siblings))
	}

	without := func(drop string) []string {
		var out []string
		for _, id := range good.RevokedIDs {
			if id != drop {
				out = append(out, id)
			}
		}
		return out
	}
	cases := map[string]func(p *BulkProof){
		"drop the id sharing a leaf": func(p *BulkProof) { p.RevokedIDs = without(b) },
		"drop the other id":          func(p *BulkProof) { p.RevokedIDs = without(c) },
		"drop the subtree recomputed": func(p *BulkProof) {
			p.RevokedIDs = without(b)
			p.SubtreeRoot = encode32(NewTree(p.RevokedIDs).compute(p.BucketStart, BucketDepth))
		},
		"add an id": func(p *BulkProof) {
			p.RevokedIDs = append(append([]string{}, p.RevokedIDs...), sameBucketAs(t, a, b, c))
			p.RevokedIDs = proofFor(NewTree(p.RevokedIDs), a).RevokedIDs
		},
		"repeat an id": func(p *BulkProof) {
			p.RevokedIDs = append([]string{p.RevokedIDs[0]}, p.RevokedIDs...)
		},
		"reverse the order": func(p *BulkProof) {
			r := append([]string{}, p.RevokedIDs...)
			for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
				r[i], r[j] = r[j], r[i]
			}
			p.RevokedIDs = r
		},
		"cut a sibling":    func(p *BulkProof) { p.Siblings = p.Siblings[1:] },
		"bad sibling hex":  func(p *BulkProof) { p.Siblings = append([]string{"zz"}, p.Siblings[1:]...) },
		"change a sibling": func(p *BulkProof) { p.Siblings = append([]string{encode32(zeroHashes[3])}, p.Siblings[1:]...) },
		"move the bucket": func(p *BulkProof) {
			p.BucketIndex ^= 1
			p.BucketStart = p.BucketIndex << (TreeDepth - BucketDepth)
			p.BucketEnd = p.BucketStart + 1<<(TreeDepth-BucketDepth)
		},
		"mismatched bucket start": func(p *BulkProof) { p.BucketStart++ },
		"bucket past the end":     func(p *BulkProof) { p.BucketIndex = 1 << BucketDepth },
	}
	for name, tamper := range cases {
		p := good
		p.RevokedIDs = append([]string{}, good.RevokedIDs...)
		p.Siblings = append([]string{}, good.Siblings...)
		tamper(&p)
		if VerifyBulkProof(p) {
			t.Errorf("%s: tampered proof accepted", name)
		}
		if _, err := RevokedByProof(a, testPrefix, p); err == nil {
			t.Errorf("%s: RevokedByProof answered from a tampered proof", name)
		}
	}
}

func TestProofFromAnotherBucketIsRefused(t *testing.T) {
	a, b := sharedLeafPair(t)
	tree := NewTree([]string{a, b})
	proof := proofFor(tree, a)
	var other string
	for i := 0; ; i++ {
		other = fmt.Sprintf("c%063x", i)
		if bucketIndex(leafIndex(other)) != proof.BucketIndex {
			break
		}
	}
	if _, err := RevokedByProof(other, testPrefix, proof); err == nil {
		t.Fatal("a proof for another bucket answered for this identifier")
	}
}

func TestNotRevokedIdAtASharedLeafChecksAsNotRevoked(t *testing.T) {
	a, b := sharedLeafPair(t)
	tree := NewTree([]string{a})
	revoked, err := RevokedByProof(b, testPrefix, proofFor(tree, b))
	if err != nil {
		t.Fatalf("proof refused: %v", err)
	}
	if revoked {
		t.Fatal("an identifier never revoked checks as revoked because it shares a leaf")
	}
}

func TestEmptyTreeProofVerifies(t *testing.T) {
	id := fmt.Sprintf("%064x", 7)
	revoked, err := RevokedByProof(id, testPrefix, proofFor(NewTree(nil), id))
	if err != nil || revoked {
		t.Fatalf("empty registry: revoked=%v err=%v", revoked, err)
	}
}

// refNode is a deliberately plain sparse Merkle tree: it filters the whole
// leaf map at every node. The fast tree must agree with it.
func refNode(leaves map[uint64][]string, prefix uint64, depth int) [32]byte {
	width := uint64(1) << (TreeDepth - depth)
	base := prefix &^ (width - 1)
	any := false
	for k := range leaves {
		if k >= base && k < base+width {
			any = true
			break
		}
	}
	if !any {
		return zeroHashes[TreeDepth-depth]
	}
	if depth == TreeDepth {
		return leafSetHash(leaves[base])
	}
	return nodeHash(refNode(leaves, base, depth+1), refNode(leaves, base+width/2, depth+1))
}

func TestTreeAgreesWithPlainReference(t *testing.T) {
	a, b := sharedLeafPair(t)
	ids := []string{a, b}
	for i := 0; i < 300; i++ {
		ids = append(ids, fmt.Sprintf("d%063x", i))
	}
	tree := NewTree(ids)
	leaves := map[uint64][]string{}
	for k, v := range tree.entries {
		leaves[k] = v
	}
	if tree.Root() != refNode(leaves, 0, 0) {
		t.Fatal("root differs from the reference")
	}
	for _, id := range ids {
		p := proofFor(tree, id)
		if p.SubtreeRoot != encode32(refNode(leaves, p.BucketStart, BucketDepth)) {
			t.Fatalf("bucket %d: subtree root differs from the reference", p.BucketIndex)
		}
		revoked, err := RevokedByProof(id, testPrefix, p)
		if err != nil || !revoked {
			t.Fatalf("%s: revoked=%v err=%v", id, revoked, err)
		}
	}
	if len(tree.entries[leafIndex(a)]) != 2 {
		t.Fatal("shared leaf does not hold both identifiers")
	}
}

// The same check through the calls the server makes: both identifiers at a
// shared leaf appear in their bucket's revoked_ids.
func TestSharedLeafBothListedInRevokedIDs(t *testing.T) {
	a, b := sharedLeafPair(t)
	tree := NewTree([]string{a, b})
	for _, id := range []string{a, b} {
		if !IsRevoked(id, proofFor(tree, id).RevokedIDs) {
			t.Fatalf("%s is missing from revoked_ids", id)
		}
	}
}

func TestProofForAnotherRegistryIsRefused(t *testing.T) {
	a, b := sharedLeafPair(t)
	p := proofFor(NewTree([]string{a, b}), a)
	p.RegistryPrefix = "EOtherRegistry"
	if _, err := RevokedByProof(a, testPrefix, p); err == nil {
		t.Fatal("a proof for another registry answered")
	}
}
