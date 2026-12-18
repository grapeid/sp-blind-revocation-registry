package merkle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/grapeid/sp-common/decode"
)

// DefaultMaxProofAge is how old a bulk proof may be when a verifier checks
// it, unless the verifier states its own limit. A revocation reaches every
// verifier within this time: a proof signed before it cannot be replayed for
// longer.
const DefaultMaxProofAge = 5 * time.Minute

// MaxClockSkew is how far ahead of the verifier's clock a proof's issued_at
// may be, for clocks that disagree a little.
const MaxClockSkew = time.Minute

// Answer is the body of GET /registry/{prefix}/bulk-proof. Proof is kept as
// received, because the signature is over its bytes with whitespace removed.
type Answer struct {
	Proof        json.RawMessage `json:"proof"`
	BRRSignature string          `json:"brr_signature"`
	SignedBy     string          `json:"signed_by"`
}

// Seen is what a verifier remembers about one registry from the last proof
// it accepted, so it can refuse one older than that. The zero value means
// none has been seen yet.
type Seen struct {
	TreeSeq    uint64
	MerkleRoot string
	Valid      bool
}

// Check is what a verifier brings to a bulk-proof answer: what it already
// holds, never what came with the answer.
type Check struct {
	// BRRAID is the registry service's identifier (brr_aid), taken from its
	// /.well-known/brr-service.json before asking for the proof. It is the
	// key the proof must be signed with.
	BRRAID string
	// RegistryPrefix is the registry the verifier asked about.
	RegistryPrefix string
	// Now is the verifier's clock.
	Now time.Time
	// MaxAge is the oldest proof accepted; zero means DefaultMaxProofAge.
	MaxAge time.Duration
	// Last is the newest proof accepted before from this registry.
	Last Seen
}

// VerifyAnswer checks a bulk-proof answer and answers whether blindedIDHex,
// the verifier's own blinded identifier, is revoked. It also returns the
// proof, for SeenOf. It refuses an answer that is:
//
//   - signed by anybody but c.BRRAID, or whose signature does not verify;
//   - for another registry, or another protocol version;
//   - older than the maximum age, or dated ahead of the verifier's clock by
//     more than MaxClockSkew;
//   - from a tree older than the last one seen (a lower tree_seq), or a
//     different tree under the same tree_seq;
//   - a proof that fails VerifyBulkProof, or covers a bucket other than
//     blindedIDHex's own (RevokedByProof).
//
// The caller remembers SeenOf(proof) for the next check.
func VerifyAnswer(body []byte, blindedIDHex string, c Check) (bool, BulkProof, error) {
	p, err := verifyAnswer(body, c)
	if err != nil {
		return false, BulkProof{}, err
	}
	revoked, err := RevokedByProof(blindedIDHex, c.RegistryPrefix, p)
	if err != nil {
		return false, BulkProof{}, err
	}
	return revoked, p, nil
}

func verifyAnswer(body []byte, c Check) (BulkProof, error) {
	var a Answer
	if err := json.Unmarshal(body, &a); err != nil {
		return BulkProof{}, fmt.Errorf("the answer does not parse: %w", err)
	}
	if c.BRRAID == "" {
		return BulkProof{}, errors.New("no registry service identifier to check the answer against")
	}
	// The signer is compared with the identifier held, never trusted from the
	// answer: anybody can sign a proof with a key of their own and name it.
	if a.SignedBy != c.BRRAID {
		return BulkProof{}, fmt.Errorf("the proof is signed by %q, not the registry service %q", a.SignedBy, c.BRRAID)
	}
	key, code, err := decode.Ed25519KeyQB64(c.BRRAID)
	if err != nil {
		return BulkProof{}, fmt.Errorf("the registry service identifier: %w", err)
	}
	if code != decode.CodeEd25519N {
		return BulkProof{}, fmt.Errorf("the registry service identifier %q is not a non-transferable key", c.BRRAID)
	}
	sig, err := decode.Ed25519Signature(a.BRRSignature)
	if err != nil {
		return BulkProof{}, fmt.Errorf("brr_signature: %w", err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, a.Proof); err != nil {
		return BulkProof{}, fmt.Errorf("the proof does not parse: %w", err)
	}
	if !ed25519.Verify(key, compact.Bytes(), sig) {
		return BulkProof{}, errors.New("the registry service's signature over the proof does not verify")
	}

	var p BulkProof
	if err := json.Unmarshal(a.Proof, &p); err != nil {
		return BulkProof{}, fmt.Errorf("the proof does not parse: %w", err)
	}
	if p.ProtocolVersion != ProtocolVersion {
		return BulkProof{}, fmt.Errorf("the proof is protocol version %q, not %q", p.ProtocolVersion, ProtocolVersion)
	}
	if p.RegistryPrefix != c.RegistryPrefix {
		return BulkProof{}, errWrongRegistry
	}
	if err := fresh(p, c); err != nil {
		return BulkProof{}, err
	}
	if !VerifyBulkProof(p) {
		return BulkProof{}, errBadProof
	}
	return p, nil
}

// SeenOf is what a verifier remembers of a proof it has accepted.
func SeenOf(p BulkProof) Seen {
	return Seen{TreeSeq: p.TreeSeq, MerkleRoot: p.MerkleRoot, Valid: true}
}

// fresh refuses a proof too old to answer with, or older than the last one
// seen. Both are needed: the age bounds how long a proof signed before a
// revocation can be replayed to a verifier that has seen nothing newer, and
// the sequence stops one that has.
func fresh(p BulkProof, c Check) error {
	issued, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil || issued.Location() != time.UTC || issued.Format(time.RFC3339) != p.IssuedAt {
		return fmt.Errorf("issued_at %q is not a UTC time in RFC 3339, whole seconds", p.IssuedAt)
	}
	maxAge := c.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxProofAge
	}
	if age := c.Now.Sub(issued); age > maxAge {
		return fmt.Errorf("%w: issued %s ago, the limit is %s", ErrStale, age.Round(time.Second), maxAge)
	}
	if issued.Sub(c.Now) > MaxClockSkew {
		return fmt.Errorf("the proof is dated %s, ahead of this clock (%s)", p.IssuedAt, c.Now.UTC().Format(time.RFC3339))
	}
	if c.Last.Valid {
		if p.TreeSeq < c.Last.TreeSeq {
			return fmt.Errorf("%w: tree_seq %d is below %d, already seen", ErrStale, p.TreeSeq, c.Last.TreeSeq)
		}
		if p.TreeSeq == c.Last.TreeSeq && p.MerkleRoot != c.Last.MerkleRoot {
			return fmt.Errorf("the registry signed two different trees as tree_seq %d", p.TreeSeq)
		}
	}
	return nil
}

// ErrStale is a proof older than the verifier accepts: past its maximum age,
// or from a tree older than one already seen.
var ErrStale = errors.New("the bulk proof is stale")
