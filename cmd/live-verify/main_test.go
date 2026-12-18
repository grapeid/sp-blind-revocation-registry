package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grapeid/sp-blind-revocation-registry/brrtest"
	"github.com/grapeid/sp-common/sign"
)

func TestLiveVerifyPassesAgainstARegistry(t *testing.T) {
	if err := run(brrtest.NewServer(t).URL); err != nil {
		t.Fatal(err)
	}
}

// Somebody between the verifier and the registry swaps every bulk proof for
// one signed with their own key, naming that key as signed_by. The verifier
// holds the registry's brr_aid from its descriptor and refuses it.
func TestLiveVerifyRefusesAProofSignedByAnotherKey(t *testing.T) {
	real := brrtest.NewServer(t)
	impostor, err := sign.LoadOrCreateIdentity(filepath.Join(t.TempDir(), "impostor.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequest(r.Method, real.URL+r.URL.RequestURI(), r.Body)
		req.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if strings.Contains(r.URL.Path, "/bulk-proof") && resp.StatusCode == http.StatusOK {
			var ans struct {
				Proof json.RawMessage `json:"proof"`
			}
			if err := json.Unmarshal(body, &ans); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			body, _ = json.Marshal(map[string]any{
				"proof": ans.Proof, "brr_signature": impostor.Sign(ans.Proof), "signed_by": impostor.AID,
			})
		}
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
	}))
	t.Cleanup(proxy.Close)

	err = run(proxy.URL)
	if err == nil {
		t.Fatal("a proof signed by a key other than the registry's brr_aid was accepted")
	}
	if !strings.Contains(err.Error(), "signed by") {
		t.Fatalf("refused, but not for the signer: %v", err)
	}
}
