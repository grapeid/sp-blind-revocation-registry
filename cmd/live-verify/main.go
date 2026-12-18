// Command live-verify runs the whole flow against a deployed registry: a new
// issuer enrolls a new registry, issues and revokes a credential, then fetches
// the bulk proof for the credential's bucket, by index, and checks the
// revocation is in it, the proof is fresh, and it is signed by the brr_aid the
// service's descriptor names.
//
//	go run ./cmd/live-verify https://your-brr.example
//
// Each run makes a throwaway issuer and registry, so it leaves one registry
// behind on the deployment.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/grapeid/sp-blind-revocation-registry/internal/blind"
	"github.com/grapeid/sp-blind-revocation-registry/internal/merkle"
	"github.com/grapeid/sp-blind-revocation-registry/internal/testissuer"
)

var client = &http.Client{Timeout: 30 * time.Second}

// maxProofBytes bounds what is read of a bulk-proof answer.
const maxProofBytes = 8 << 20

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: live-verify <registry base URL>")
		os.Exit(2)
	}
	if err := run(strings.TrimRight(os.Args[1], "/")); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL", err)
		os.Exit(1)
	}
	fmt.Println("PASS: enrolled, issued, revoked, and found the revocation in a signed bulk proof")
}

func run(base string) error {
	is, err := testissuer.New()
	if err != nil {
		return err
	}
	prefix, inception, err := is.Registry()
	if err != nil {
		return err
	}
	enrol, err := is.Enrolment(prefix, inception)
	if err != nil {
		return err
	}
	if err := post(base+"/registry/enroll", enrol); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	fmt.Println("OK enroll", prefix)

	blinded := blind.BlindedID("EAcredLiveVerify"+prefix[:16], "registry-salt-live-verify")
	for seq, eventType := range []string{"iss", "rev"} {
		ev, err := is.Event(prefix, blinded, eventType, seq+1)
		if err != nil {
			return err
		}
		if err := post(base+"/registry/"+prefix+"/event", ev); err != nil {
			return fmt.Errorf("event %s: %w", eventType, err)
		}
		fmt.Println("OK event", eventType)
	}

	// The registry's identifier comes from its descriptor, fetched before
	// the proof: the proof must be signed by it, whatever the answer names.
	brrAID, err := descriptor(base)
	if err != nil {
		return fmt.Errorf("descriptor: %w", err)
	}
	// The bucket is computed here and only its index is sent, so the registry
	// never sees the identifier being checked.
	bucket := strconv.FormatUint(merkle.BucketOf(blinded), 10)
	resp, err := client.Get(base + "/registry/" + prefix + "/bulk-proof?bucket=" + bucket)
	if err != nil {
		return fmt.Errorf("bulk-proof: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxProofBytes))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bulk-proof: %d %s", resp.StatusCode, body)
	}
	proof, err := merkle.VerifyAnswer(body, merkle.Check{
		BRRAID: brrAID, RegistryPrefix: prefix, Now: time.Now(), MaxAge: merkle.DefaultMaxProofAge,
	})
	if err != nil {
		return fmt.Errorf("bulk-proof: %w", err)
	}
	revoked, err := merkle.RevokedByProof(blinded, prefix, proof)
	if err != nil {
		return fmt.Errorf("bulk-proof: %w", err)
	}
	if !revoked {
		return fmt.Errorf("bulk-proof: the revoked id is not in revoked_ids")
	}
	fmt.Println("OK bulk-proof, signed by", brrAID, "at tree_seq", proof.TreeSeq)
	return nil
}

// descriptor reads the registry service's identifier (brr_aid) from its
// /.well-known/brr-service.json, and refuses a service that speaks another
// protocol version.
func descriptor(base string) (string, error) {
	resp, err := client.Get(base + "/.well-known/brr-service.json")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%d", resp.StatusCode)
	}
	var d struct {
		BRRAID          string `json:"brr_aid"`
		ProtocolVersion string `json:"protocol_version"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&d); err != nil {
		return "", err
	}
	if d.ProtocolVersion != merkle.ProtocolVersion {
		return "", fmt.Errorf("the service speaks protocol %q, this checks %q", d.ProtocolVersion, merkle.ProtocolVersion)
	}
	if d.BRRAID == "" {
		return "", fmt.Errorf("the service names no brr_aid")
	}
	return d.BRRAID, nil
}

func post(url string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%d %s", resp.StatusCode, msg)
	}
	return nil
}
