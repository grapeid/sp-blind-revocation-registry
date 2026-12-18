package merkle

import (
	"encoding/binary"
	"errors"
	"sort"

	"github.com/zeebo/blake3"
)

const (
	TreeDepth       = 32
	MinBucketLeaves = 100
	BucketDepth     = 7
)

var zeroHashes [TreeDepth + 1][32]byte

func init() {
	zeroHashes[0] = blake3.Sum256([]byte("brr:empty:0"))
	for i := 1; i <= TreeDepth; i++ {
		zeroHashes[i] = nodeHash(zeroHashes[i-1], zeroHashes[i-1])
	}
}

func leafHash(blindedIDHex string) [32]byte {
	return blake3.Sum256(append([]byte("brr:leaf:"), []byte(blindedIDHex)...))
}

func nodeHash(left, right [32]byte) [32]byte {
	buf := make([]byte, 64)
	copy(buf[:32], left[:])
	copy(buf[32:], right[:])
	return blake3.Sum256(buf)
}

// leafSetHash commits to every identifier that shares one leaf index.
// A leaf holding one identifier hashes exactly as leafHash does, so the
// root of a tree in which no two identifiers share an index is unchanged.
// Two or more are hashed in ascending order, each preceded by its length
// as eight big-endian bytes, under a domain that differs from
// "brr:leaf:" at its ninth byte, so a set can never be read as one
// identifier or as another set.
func leafSetHash(ids []string) [32]byte {
	if len(ids) == 1 {
		return leafHash(ids[0])
	}
	h := blake3.New()
	_, _ = h.Write([]byte("brr:leafset:"))
	var n [8]byte
	for _, id := range ids {
		binary.BigEndian.PutUint64(n[:], uint64(len(id)))
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(id))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Tree is a sparse Merkle tree over revoked blinded identifiers. Each leaf
// holds the ascending, duplicate-free set of every identifier whose index
// it is, so two identifiers sharing a 32-bit index are both kept.
type Tree struct {
	entries map[uint64][]string
	keys    []uint64 // the occupied leaf indexes, ascending
}

func NewTree(revoked []string) *Tree {
	t := &Tree{entries: map[uint64][]string{}}
	seen := map[string]bool{}
	for _, id := range revoked {
		if seen[id] {
			continue
		}
		seen[id] = true
		idx := leafIndex(id)
		if _, ok := t.entries[idx]; !ok {
			t.keys = append(t.keys, idx)
		}
		t.entries[idx] = append(t.entries[idx], id)
	}
	for _, ids := range t.entries {
		sort.Strings(ids)
	}
	sort.Slice(t.keys, func(i, j int) bool { return t.keys[i] < t.keys[j] })
	return t
}

func leafIndex(blindedIDHex string) uint64 {
	h := leafHash(blindedIDHex)
	return binary.BigEndian.Uint64(h[:8]) & ((1 << TreeDepth) - 1)
}

func bucketIndex(leafIdx uint64) uint64 {
	return leafIdx >> (TreeDepth - BucketDepth)
}

func (t *Tree) Root() [32]byte {
	return t.compute(0, 0)
}

// compute returns the hash of the node at depth whose leaves are the
// indexes sharing prefix's top depth bits.
func (t *Tree) compute(prefix uint64, depth int) [32]byte {
	width := uint64(1) << (TreeDepth - depth)
	base := prefix &^ (width - 1)
	lo := sort.Search(len(t.keys), func(i int) bool { return t.keys[i] >= base })
	hi := sort.Search(len(t.keys), func(i int) bool { return t.keys[i] >= base+width })
	return t.computeSpan(base, depth, t.keys[lo:hi])
}

// computeSpan hashes the node at depth starting at base, given exactly the
// occupied indexes under it.
func (t *Tree) computeSpan(base uint64, depth int, keys []uint64) [32]byte {
	if len(keys) == 0 {
		return zeroHashes[TreeDepth-depth]
	}
	if depth == TreeDepth {
		return leafSetHash(t.entries[base])
	}
	right := base | 1<<(TreeDepth-depth-1)
	split := sort.Search(len(keys), func(i int) bool { return keys[i] >= right })
	return nodeHash(
		t.computeSpan(base, depth+1, keys[:split]),
		t.computeSpan(right, depth+1, keys[split:]),
	)
}

// BulkProof is a herd-privacy subtree for local verifier finalization.
// SubtreeRoot is the node at depth BucketDepth that covers the whole bucket,
// RevokedIDs is every revoked identifier in that bucket in ascending order,
// and Siblings carries SubtreeRoot to MerkleRoot, nearest the bucket first.
type BulkProof struct {
	RegistryPrefix string   `json:"registry_prefix"`
	MerkleRoot     string   `json:"merkle_root"`
	BucketIndex    uint64   `json:"bucket_index"`
	BucketStart    uint64   `json:"bucket_start"`
	BucketEnd      uint64   `json:"bucket_end"`
	RevokedIDs     []string `json:"revoked_ids"`
	SubtreeRoot    string   `json:"subtree_root"`
	Siblings       []string `json:"siblings"`
}

func (t *Tree) BulkProofFor(blindedIDHex string) BulkProof {
	idx := leafIndex(blindedIDHex)
	bucket := bucketIndex(idx)
	start := bucket << (TreeDepth - BucketDepth)
	end := start + (1 << (TreeDepth - BucketDepth))

	revoked := []string{}
	lo := sort.Search(len(t.keys), func(i int) bool { return t.keys[i] >= start })
	for _, k := range t.keys[lo:] {
		if k >= end {
			break
		}
		revoked = append(revoked, t.entries[k]...)
	}
	sort.Strings(revoked)

	return BulkProof{
		MerkleRoot:  encode32(t.Root()),
		BucketIndex: bucket,
		BucketStart: start,
		BucketEnd:   end,
		RevokedIDs:  revoked,
		SubtreeRoot: encode32(t.compute(start, BucketDepth)),
		Siblings:    t.siblingsForBucket(start, BucketDepth),
	}
}

func (t *Tree) siblingsForBucket(start uint64, depth int) []string {
	siblings := []string{}
	prefix := start
	for d := depth; d > 0; d-- {
		shift := TreeDepth - d
		sibPrefix := prefix ^ (1 << shift)
		siblings = append(siblings, encode32(t.compute(sibPrefix, d)))
		prefix &^= 1 << shift
	}
	return siblings
}

func IsRevoked(blindedIDHex string, revoked []string) bool {
	for _, id := range revoked {
		if id == blindedIDHex {
			return true
		}
	}
	return false
}

// VerifyBulkProof checks that a bulk proof is internally consistent and
// composes to its merkle root: the bucket fields agree with each other,
// revoked_ids is strictly ascending, every listed identifier falls in the
// bucket, the listed identifiers rebuild subtree_root exactly (so none can
// be left out or added), and the siblings carry subtree_root to the root.
// It does not check the registry's signature over the proof.
func VerifyBulkProof(proof BulkProof) bool {
	subDepth := TreeDepth - BucketDepth
	if proof.BucketIndex >= 1<<BucketDepth ||
		proof.BucketStart != proof.BucketIndex<<subDepth ||
		proof.BucketEnd != proof.BucketStart+(1<<subDepth) {
		return false
	}
	if len(proof.Siblings) != BucketDepth {
		return false
	}
	for _, sib := range proof.Siblings {
		if _, err := decode32(sib); err != nil {
			return false
		}
	}
	for i, id := range proof.RevokedIDs {
		if i > 0 && proof.RevokedIDs[i-1] >= id {
			return false
		}
		if bucketIndex(leafIndex(id)) != proof.BucketIndex {
			return false
		}
	}
	subRoot, err := decode32(proof.SubtreeRoot)
	if err != nil {
		return false
	}
	if NewTree(proof.RevokedIDs).compute(proof.BucketStart, BucketDepth) != subRoot {
		return false
	}
	recomputed := composeToRoot(subRoot, proof.BucketStart, proof.Siblings, BucketDepth)
	root, err := decode32(proof.MerkleRoot)
	if err != nil {
		return false
	}
	return recomputed == root
}

// RevokedByProof answers whether blindedIDHex is revoked in the registry
// registryPrefix according to a bulk proof. It refuses a proof that fails
// VerifyBulkProof, one that names another registry, and one whose bucket is
// not the identifier's own, since such a proof cannot show the identifier
// absent.
//
// The answer is only as good as the proof's merkle_root: it checks nothing
// about who produced that root. The caller must first verify the registry's
// signature over the proof (the compact JSON of the proof object) against
// the registry's own key.
func RevokedByProof(blindedIDHex, registryPrefix string, proof BulkProof) (bool, error) {
	if proof.RegistryPrefix != registryPrefix {
		return false, errWrongRegistry
	}
	if !VerifyBulkProof(proof) {
		return false, errBadProof
	}
	if bucketIndex(leafIndex(blindedIDHex)) != proof.BucketIndex {
		return false, errWrongBucket
	}
	return IsRevoked(blindedIDHex, proof.RevokedIDs), nil
}

var (
	errBadProof      = errors.New("bulk proof does not verify")
	errWrongBucket   = errors.New("bulk proof covers another bucket")
	errWrongRegistry = errors.New("bulk proof is for another registry")
)

func composeToRoot(subRoot [32]byte, bucketStart uint64, siblings []string, depth int) [32]byte {
	cur := subRoot
	prefix := bucketStart
	for i, sibHex := range siblings {
		d := depth - i
		if d <= 0 {
			break
		}
		sib, _ := decode32(sibHex)
		shift := TreeDepth - d
		if (prefix>>shift)%2 == 0 {
			cur = nodeHash(cur, sib)
		} else {
			cur = nodeHash(sib, cur)
		}
		prefix &^= 1 << shift
	}
	return cur
}

func encode32(b [32]byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, v := range b {
		out[i*2] = hexdigits[v>>4]
		out[i*2+1] = hexdigits[v&0x0f]
	}
	return string(out)
}

func decode32(hexStr string) ([32]byte, error) {
	var out [32]byte
	if len(hexStr) != 64 {
		return out, errInvalidHex
	}
	for i := 0; i < 32; i++ {
		var v byte
		for j := 0; j < 2; j++ {
			c := hexStr[i*2+j]
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= c - '0'
			case c >= 'a' && c <= 'f':
				v |= c - 'a' + 10
			case c >= 'A' && c <= 'F':
				v |= c - 'A' + 10
			default:
				return out, errInvalidHex
			}
		}
		out[i] = v
	}
	return out, nil
}

var errInvalidHex = &hexError{}

type hexError struct{}

func (e *hexError) Error() string { return "invalid hex" }
