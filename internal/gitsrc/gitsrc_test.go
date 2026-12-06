package gitsrc

import (
	"context"
	"strings"
	"testing"
)

func TestSplit(t *testing.T) {
	for _, c := range []struct {
		in, url, ref string
		ok           bool
	}{
		{"https://github.com/o/r", "https://github.com/o/r", "", true},
		{"https://github.com/o/r.git#v1.2.0", "https://github.com/o/r.git", "v1.2.0", true},
		{"ssh://git@host/o/r#release/2026", "ssh://git@host/o/r", "release/2026", true},
		{"git@github.com:o/r.git", "git@github.com:o/r.git", "", true},
		{"git://host/r", "git://host/r", "", true},
		{"file:///etc", "", "", false},
		{"ext::sh -c touch% /tmp/pwned", "", "", false},
		{"./local/dir", "", "", false},
		{"-uhttps://x", "", "", false},
		{"https://h/r#--upload-pack=x", "", "", false},
		{"https://h/r#a..b", "", "", false},
		{"git@host:-oProxyCommand=x", "", "", false},
		{"https://h/r x", "", "", false},
	} {
		url, ref, err := split(c.in)
		if (err == nil) != c.ok || url != c.url || ref != c.ref {
			t.Errorf("split(%q) = %q %q %v, want %q %q ok=%v", c.in, url, ref, err, c.url, c.ref, c.ok)
		}
	}
}

func TestLooksRemote(t *testing.T) {
	if !LooksRemote("https://h/r#--bad") || LooksRemote("internal/deps") || LooksRemote("C:/x") {
		t.Fatal("LooksRemote")
	}
}

func TestFetchRejects(t *testing.T) {
	if _, err := Fetch(context.Background(), "https://h/r#-x", nil); err == nil || !strings.Contains(err.Error(), "bad ref") {
		t.Fatalf("err %v", err)
	}
}

func TestRedact(t *testing.T) {
	got := Redact("fatal: could not read https://user:tok3n@github.com/o/r and ssh://git@h/r")
	if strings.Contains(got, "tok3n") || strings.Contains(got, "user:") || !strings.Contains(got, "https://[redacted]@github.com/o/r") {
		t.Fatal(got)
	}
}
