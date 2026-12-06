package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestProbeTargets(t *testing.T) {
	file := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(file, []byte("# mail\nsmtp://a.example\n\n  b.example:443  # web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := probeTargets([]string{"ssh://c.example", "-f", file, "--file=-"}, strings.NewReader("mx://d.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ssh://c.example", "smtp://a.example", "b.example:443", "mx://d.example"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	got, err = probeTargets([]string{"-"}, strings.NewReader("e.example\n"))
	if err != nil || !reflect.DeepEqual(got, []string{"e.example"}) {
		t.Fatalf("bare - for stdin: %v %v", got, err)
	}
	if _, err := probeTargets([]string{"-f"}, nil); err == nil {
		t.Fatal("-f without a file accepted")
	}
	big := strings.Repeat("a.example\n", maxTargets+1)
	if _, err := probeTargets([]string{"-f", "-"}, strings.NewReader(big)); err == nil {
		t.Fatal("target cap not enforced")
	}
}

func TestJobsFlag(t *testing.T) {
	opt, _, err := parseGlobals([]string{"--jobs", "4", "probe", "x"})
	if err != nil || opt.Jobs != 4 {
		t.Fatalf("%+v %v", opt, err)
	}
	for _, bad := range []string{"0", "65", "x"} {
		if _, _, err := parseGlobals([]string{"--jobs=" + bad, "probe"}); err == nil {
			t.Errorf("--jobs=%s accepted", bad)
		}
	}
}
