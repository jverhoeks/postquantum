package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jverhoeks/postquantum/internal/command"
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

// Every target read from a file is trimmed, non-empty and has no comment.
func FuzzProbeTargets(f *testing.F) {
	f.Add("a.example\n# c\n\n b.example # d\n")
	f.Add("#\n#\n")
	f.Add("x\r\ny")
	f.Fuzz(func(t *testing.T, in string) {
		got, err := probeTargets([]string{"-"}, strings.NewReader(in))
		if err != nil {
			return
		}
		if len(got) > maxTargets {
			t.Fatalf("%d targets", len(got))
		}
		for _, g := range got {
			if g == "" || g != strings.TrimSpace(g) || strings.Contains(g, "#") || strings.Contains(g, "\n") {
				t.Fatalf("bad target %q", g)
			}
		}
	})
}

// Usage errors exit 2 and never reach the network.
func TestDispatchUsageErrors(t *testing.T) {
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	stdout := os.Stdout
	os.Stdout = devnull
	defer func() { os.Stdout = stdout }()

	opt := command.Options{NoSave: true}
	for _, c := range []struct {
		args []string
		code int
		err  bool
	}{
		{[]string{"help"}, 0, false},
		{[]string{"version"}, 0, false},
		{[]string{"--version"}, 0, false},
		{[]string{"nope"}, 2, true},
		{[]string{"cloud"}, 2, true},
		{[]string{"cloud", "gcp"}, 2, true},
		{[]string{"gen"}, 2, true},
		{[]string{"gen", "pgp"}, 2, true},
	} {
		code, err := dispatch(context.Background(), opt, c.args)
		if code != c.code || (err != nil) != c.err {
			t.Errorf("%v: code %d err %v, want %d err=%v", c.args, code, err, c.code, c.err)
		}
	}
}

func TestParseGlobalsErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--timeout"}, {"--timeout", "abc"}, {"--jobs", "0"}, {"--save-dir"}, {"--openssl"},
		{"--color"}, {"--color", "rainbow"}, {"--color=yes"},
	} {
		if _, _, err := parseGlobals(args); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
	opt, rest, err := parseGlobals([]string{"probe", "--json", "--timeout", "3s", "h"})
	if err != nil || !opt.JSON || opt.Timeout.String() != "3s" || len(rest) != 2 {
		t.Fatalf("opt %+v rest %v err %v", opt, rest, err)
	}
}

func TestParseColorFlags(t *testing.T) {
	for args, want := range map[string]string{
		"--color=always": "always", "--no-color": "never", "--plain": "plain", "": "",
	} {
		var in []string
		if args != "" {
			in = []string{args}
		}
		opt, _, err := parseGlobals(append(in, "doctor"))
		if err != nil || opt.Color != want {
			t.Errorf("%q: color %q err %v, want %q", args, opt.Color, err, want)
		}
	}
	opt, _, err := parseGlobals([]string{"--color", "never", "doctor"})
	if err != nil || opt.Color != "never" {
		t.Fatalf("--color never: %q %v", opt.Color, err)
	}
}

func TestParseCloudFlags(t *testing.T) {
	opt, rest, err := parseGlobals([]string{"cloud", "aws", "--region", "eu-central-1", "--profile=audit", "--services", "s3, alb", "--services=kms"})
	if err != nil {
		t.Fatal(err)
	}
	if opt.Region != "eu-central-1" || opt.Profile != "audit" || strings.Join(opt.Services, ",") != "s3,alb,kms" {
		t.Errorf("opt = %+v", opt)
	}
	if strings.Join(rest, " ") != "cloud aws" {
		t.Errorf("rest = %v", rest)
	}
	if _, _, err := parseGlobals([]string{"--region"}); err == nil {
		t.Error("--region without a value should fail")
	}
}
