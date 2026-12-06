package command

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync/atomic"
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

// stallServers accept and hold connections without a word, so each probe
// waits out its timeout. It reports the most connections open at once.
func stallServers(t *testing.T, n int) ([]string, func() int32) {
	t.Helper()
	var open, peak atomic.Int32
	var targets []string
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					now := open.Add(1)
					for {
						p := peak.Load()
						if now <= p || peak.CompareAndSwap(p, now) {
							break
						}
					}
					_, _ = io.Copy(io.Discard, c) // until the client gives up
					open.Add(-1)
					c.Close()
				}()
			}
		}()
		targets = append(targets, fmt.Sprintf("tls://127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port))
	}
	return targets, peak.Load
}

func TestProbeJobsLimit(t *testing.T) {
	targets, peak := stallServers(t, 8)
	run := Probe(context.Background(), targets, Options{Timeout: 300 * time.Millisecond, Jobs: 2})
	// The server sees a close a moment after the client's slot frees, and
	// the in-process probe redials at once, so on a slow runner both slots
	// can overlap a close still in flight. Without the limit the peak is 8.
	if p := peak(); p < 2 || p > 4 {
		t.Fatalf("peak %d connections at once with --jobs 2", p)
	}
	if n := len(run.Sections[0].Findings); n != len(targets) {
		t.Fatalf("%d findings for %d targets", n, len(targets))
	}
}

// A cancelled run returns at once with a finding per target.
func TestProbeCancel(t *testing.T) {
	targets, _ := stallServers(t, 4)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	run := Probe(ctx, targets, Options{Timeout: 5 * time.Second, Jobs: 1})
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("cancelled run took %s", d)
	}
	if n := len(run.Sections[0].Findings); n != len(targets) {
		t.Fatalf("%d findings for %d targets", n, len(targets))
	}
}
