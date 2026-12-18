package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/grapeid/sp-blind-revocation-registry/internal/blind"
	"github.com/grapeid/sp-blind-revocation-registry/internal/merkle"
)

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

// serviceAID is the registry service's identifier as a verifier learns it,
// from the service descriptor.
func serviceAID(t *testing.T, h http.Handler) string {
	t.Helper()
	var d struct {
		BRRAID          string `json:"brr_aid"`
		ProtocolVersion string `json:"protocol_version"`
	}
	if err := json.Unmarshal(get(t, h, "/.well-known/brr-service.json").Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.ProtocolVersion != merkle.ProtocolVersion {
		t.Fatalf("the service speaks %q", d.ProtocolVersion)
	}
	return d.BRRAID
}

// bulkProof asks for id's bucket by index, as a verifier does, and checks the
// answer as a verifier does.
func bulkProof(t *testing.T, h http.Handler, prefix, id string, last merkle.Seen) (merkle.BulkProof, error) {
	t.Helper()
	w := get(t, h, "/registry/"+prefix+"/bulk-proof?bucket="+strconv.FormatUint(merkle.BucketOf(id), 10))
	if w.Code != http.StatusOK {
		t.Fatalf("bulk-proof %d: %s", w.Code, w.Body.String())
	}
	return merkle.VerifyAnswer(w.Body.Bytes(), merkle.Check{
		BRRAID: serviceAID(t, h), RegistryPrefix: prefix, Now: time.Now(), Last: last,
	})
}

// An issuer enrolls a registry, issues and revokes a credential, and a
// verifier finds the revocation in a bulk proof it asked for by bucket.
func TestBRRSteelThread(t *testing.T) {
	h, _ := newRegistry(t)
	is := newIssuer(t)
	prefix, inception := is.registry()
	mustSend(t, h, "/registry/enroll", is.enrolment(prefix, inception))

	blinded := blind.BlindedID("EAcredSteelThread123456789012345678901234", "registry-salt-private-acdc-attr")
	mustSend(t, h, "/registry/"+prefix+"/event", is.event(prefix, blinded, "iss", "1"))
	mustSend(t, h, "/registry/"+prefix+"/event", is.event(prefix, blinded, "rev", "2"))

	proof, err := bulkProof(t, h, prefix, blinded, merkle.Seen{})
	if err != nil {
		t.Fatalf("bulk proof does not verify: %v", err)
	}
	revoked, err := merkle.RevokedByProof(blinded, prefix, proof)
	if err != nil {
		t.Fatalf("bulk proof does not verify: %v", err)
	}
	if !revoked {
		t.Fatalf("revoked blinded id not in bulk proof: %v", proof.RevokedIDs)
	}
}

// The signed proof carries when it was signed and the registry's tree_seq,
// which goes up with every event, so a verifier that has seen the proof after
// a revocation refuses the one from before it.
func TestABulkProofSignsItsTimeAndSequence(t *testing.T) {
	h, _ := newRegistry(t)
	is := newIssuer(t)
	prefix, inception := is.registry()
	mustSend(t, h, "/registry/enroll", is.enrolment(prefix, inception))
	blinded := blind.BlindedID("EAcredReplay", "salt")
	mustSend(t, h, "/registry/"+prefix+"/event", is.event(prefix, blinded, "iss", "1"))

	bucket := "/registry/" + prefix + "/bulk-proof?bucket=" + strconv.FormatUint(merkle.BucketOf(blinded), 10)
	before := get(t, h, bucket).Body.Bytes()

	// The signed bytes themselves hold issued_at and tree_seq.
	var signed struct {
		Proof map[string]json.RawMessage `json:"proof"`
	}
	if err := json.Unmarshal(before, &signed); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"issued_at", "tree_seq", "protocol_version"} {
		if _, ok := signed.Proof[field]; !ok {
			t.Fatalf("the signed proof has no %s", field)
		}
	}

	mustSend(t, h, "/registry/"+prefix+"/event", is.event(prefix, blinded, "rev", "2"))
	after, err := bulkProof(t, h, prefix, blinded, merkle.Seen{})
	if err != nil {
		t.Fatal(err)
	}
	if revoked, _ := merkle.RevokedByProof(blinded, prefix, after); !revoked {
		t.Fatal("the revocation is not in the newer proof")
	}
	_, err = merkle.VerifyAnswer(before, merkle.Check{
		BRRAID: serviceAID(t, h), RegistryPrefix: prefix, Now: time.Now(), Last: merkle.SeenOf(after),
	})
	if err == nil {
		t.Fatal("the proof from before the revocation was accepted after the newer one was seen")
	}
}

// The registry never receives the identifier being checked: there is no
// lookup by identifier, and a bulk proof is asked for by bucket index only.
func TestTheRegistryRefusesARequestCarryingAnID(t *testing.T) {
	h, _ := newRegistry(t)
	is := newIssuer(t)
	prefix, inception := is.registry()
	mustSend(t, h, "/registry/enroll", is.enrolment(prefix, inception))
	blinded := blind.BlindedID("EAcredBlind", "salt")
	mustSend(t, h, "/registry/"+prefix+"/event", is.event(prefix, blinded, "rev", "1"))

	for _, path := range []string{
		"/registry/" + prefix + "/bulk-proof?bucket_hint=" + blinded,
		"/registry/" + prefix + "/bulk-proof?bucket=" + blinded,
		"/registry/" + prefix + "/bulk-proof?bucket=0&bucket_hint=" + blinded,
		"/registry/" + prefix + "/bulk-proof?bucket=0&bucket=1",
		"/registry/" + prefix + "/bulk-proof",
		"/registry/" + prefix + "/proof/" + blinded,
	} {
		if w := get(t, h, path); w.Code == http.StatusOK {
			t.Errorf("%s answered %d: %s", path, w.Code, w.Body.String())
		}
	}
	if w := get(t, h, "/registry/"+prefix+"/bulk-proof?bucket=127"); w.Code != http.StatusOK {
		t.Fatalf("a request by bucket index gave %d", w.Code)
	}
}
