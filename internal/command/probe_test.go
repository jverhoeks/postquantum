package command

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

// Probes run at once, but findings come back in the order given.
func TestProbeKeepsOrder(t *testing.T) {
	var targets []string
	for i := 0; i < 6; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close() // closed port: a fast, deterministic failure
		targets = append(targets, fmt.Sprintf("tls://127.0.0.1:%d", port))
	}
	run := Probe(context.Background(), targets, Options{Timeout: 2 * time.Second, Jobs: 3})
	var got []string
	for _, sec := range run.Sections {
		for _, f := range sec.Findings {
			got = append(got, f.Subject)
		}
	}
	if len(got) != len(targets) {
		t.Fatalf("got %d findings %v", len(got), got)
	}
	for i := range targets {
		if got[i] != targets[i] {
			t.Fatalf("finding %d is %s, want %s", i, got[i], targets[i])
		}
	}
}
