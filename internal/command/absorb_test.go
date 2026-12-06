package command

import (
	"strings"
	"testing"

	"github.com/jverhoeks/postquantum/internal/model"
)

func chainFinding(h model.Handshake) *model.Finding {
	run := &model.Run{}
	absorb(run, h)
	for _, s := range run.Sections {
		for i, f := range s.Findings {
			if strings.HasSuffix(f.Subject, " chain") || strings.HasSuffix(f.Subject, " issuer") {
				return &s.Findings[i]
			}
		}
	}
	return nil
}

func TestAbsorbChainFindings(t *testing.T) {
	// An intermediate the server did not send is a warning.
	f := chainFinding(model.Handshake{Target: "tls://a.example", VerifyOK: true, MissingIssuers: []string{"Test Intermediate"}})
	if f == nil || f.Level != "warn" || !strings.Contains(f.Detail, "Test Intermediate") {
		t.Fatalf("got %+v", f)
	}
	// A complete chain says nothing about issuers.
	if f := chainFinding(model.Handshake{Target: "tls://a.example", VerifyOK: true}); f != nil {
		t.Fatalf("complete chain gave %+v", f)
	}
	// A fetch that did not help is reported as such.
	f = chainFinding(model.Handshake{Target: "tls://a.example", Fetched: []string{"http://ca.example/i.der"}})
	if f == nil || f.Level != "info" || !strings.Contains(f.Detail, "still does not verify") {
		t.Fatalf("got %+v", f)
	}
}
