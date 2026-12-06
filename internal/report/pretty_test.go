package report

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

func prettyRun() *model.Run {
	good := model.Score{Name: "a.example:443", Family: "pq-hybrid", Points: 90, Band: "good", Reasons: []string{"Hybrid post-quantum key exchange X25519MLKEM768."}}
	bad := model.Score{Name: "b.example:443", Family: "elliptic", Points: 35, Band: "alarm", Alarm: true, Reasons: []string{"Elliptic X25519 key exchange.", "Still accepts old cryptography: TLSv1.0."}}
	return &model.Run{
		Version: "1.0.0", Command: "probe",
		Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Args: []string{"a.example", "b.example"},
		Sections: []model.Section{{
			Title:    "Probes",
			Notes:    []string{"a note"},
			Findings: []model.Finding{Finding(good), Finding(bad), {Level: "warn", Subject: "c.example", Detail: "connection refused"}},
		}},
		Actions: []string{"Turn off TLS 1.0."},
		Summary: map[string]int{"scores": 2, "pq-hybrid": 1, "elliptic": 1},
		SavedTo: "out/run.json",
	}
}

func TestWritePrettyGolden(t *testing.T) {
	var b strings.Builder
	WritePretty(&b, prettyRun(), Style{Width: 72})
	want := `pqcheck 1.0.0 · probe · 2026-01-02 03:04 UTC
a.example b.example

[✗ ACTION NEEDED]  ✗ 1 fail  ! 1 warn  ✓ 1 ok
post-quantum ██████████░░░░░░░░░░ 1/2  pq-hybrid 1 · elliptic 1

── Probes ──────────────────────────────────────────────────────────────
  › a note
  ✓ OK    a.example:443                         pq-hybrid █████████░  90
          ✓ Hybrid post-quantum key exchange X25519MLKEM768.
  ✗ FAIL  b.example:443                         elliptic  ███░░░░░░░  35
          • Elliptic X25519 key exchange.
          ✗ Still accepts old cryptography: TLSv1.0.
  ! WARN  c.example
          connection refused

Needs attention
  ✗ b.example:443  Still accepts old cryptography: TLSv1.0.
  ! c.example  connection refused

Next steps
   1. Turn off TLS 1.0.

saved out/run.json
`
	if got := b.String(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// With colour on, every escape is closed and the text matches the plain
// rendering once escapes are stripped.
func TestWritePrettyColor(t *testing.T) {
	var plain, color strings.Builder
	WritePretty(&plain, prettyRun(), Style{Width: 72})
	WritePretty(&color, prettyRun(), Style{Width: 72, Color: true})
	if !strings.Contains(color.String(), "\x1b[31") {
		t.Fatal("no red in colour output")
	}
	stripped := stripANSI(color.String())
	// The verdict label differs: brackets without colour, padding with.
	stripped = strings.Replace(stripped, " ✗ ACTION NEEDED ", "[✗ ACTION NEEDED]", 1)
	if stripped != plain.String() {
		t.Fatalf("colour text differs:\n%s\nvs\n%s", stripped, plain.String())
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	esc := false
	for _, r := range s {
		switch {
		case esc:
			if r == 'm' {
				esc = false
			}
		case r == '\x1b':
			esc = true
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestWrapWords(t *testing.T) {
	got := wrapWords("one two three four five", 9)
	want := []string{"one two", "three", "four five"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	if got := wrapWords("averyveryverylongword x", 5); got[0] != "averyveryverylongword" {
		t.Fatalf("long word split: %q", got)
	}
}

func TestReasonKind(t *testing.T) {
	cases := map[string]int{
		"Still accepts old cryptography: TLSv1.0.":          kindBad,
		"RSA key exchange has no forward secrecy.":          kindBad,
		"Also accepts TLS 1.2. TLS 1.2 cannot carry ML-KEM": kindCaution,
		"Hybrid post-quantum key exchange X25519MLKEM768.":  kindGood,
		"Host key ssh-ed25519.":                             kindNeutral,
	}
	for r, want := range cases {
		if got := reasonKind(r); got != want {
			t.Errorf("%q: kind %d, want %d", r, got, want)
		}
	}
}

func TestDecide(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Setenv("COLUMNS", "")
	if pretty, _ := Decide("auto", f); pretty {
		t.Fatal("a file got the terminal layout")
	}
	if pretty, st := Decide("always", f); !pretty || !st.Color {
		t.Fatal("always did not force colour")
	}
	if pretty, _ := Decide("plain", f); pretty {
		t.Fatal("plain gave the terminal layout")
	}
	t.Setenv("COLUMNS", "77")
	if _, st := Decide("always", f); st.Width != 77 {
		t.Fatalf("width %d, want COLUMNS 77", st.Width)
	}
}

func TestTables(t *testing.T) {
	run := &model.Run{Command: "ssh", Tables: []model.Table{{
		Title:   "Keys to update",
		Columns: []string{"ID", "Name", "Key", "Path"},
		Rows: [][]string{
			{"abc", "id_rsa", "rsa 3072", "~/.ssh/id_rsa.pub"},
			{"defghij", "x", "ed25519", "agent Secretive"},
		},
	}}}
	var classic, pretty strings.Builder
	Write(&classic, run)
	WritePretty(&pretty, run, Style{Width: 72})
	for _, out := range []string{classic.String(), pretty.String()} {
		if !strings.Contains(out, "Keys to update") {
			t.Fatalf("no title:\n%s", out)
		}
		if !strings.Contains(out, "  ID       Name    Key       Path\n") {
			t.Fatalf("header not aligned:\n%s", out)
		}
		if !strings.Contains(out, "  defghij  x       ed25519   agent Secretive\n") {
			t.Fatalf("row not aligned:\n%s", out)
		}
	}
	var col strings.Builder
	WritePretty(&col, run, Style{Width: 72, Color: true})
	tail := func(s string) string { return s[strings.Index(s, "── Keys"):] }
	if tail(stripANSI(col.String())) != tail(pretty.String()) {
		t.Fatalf("colour changes the table text:\n%s", stripANSI(col.String()))
	}
}

func TestPadRowClips(t *testing.T) {
	tab := model.Table{Columns: []string{"A", "Path"}, Rows: [][]string{{"x", strings.Repeat("p", 80)}}}
	w := colWidths(tab, 30)
	got := padRow(tab.Rows[0], w)
	if len([]rune(got)) > 30 || !strings.HasSuffix(got, "…") {
		t.Fatalf("%q", got)
	}
}

func TestHideOK(t *testing.T) {
	run := &model.Run{Command: "x", Sections: []model.Section{
		{Title: "Mixed", Findings: []model.Finding{{Level: "ok", Subject: "good-one"}, {Level: "watch", Subject: "old-one"}}},
		{Title: "AllGood", Findings: []model.Finding{{Level: "ok", Subject: "fine"}}},
		{Title: "NotesOnly", Notes: []string{"context"}},
	}}
	var b strings.Builder
	WritePretty(&b, run, Style{HideOK: true, Width: 100})
	out := b.String()
	if strings.Contains(out, "good-one") || strings.Contains(out, "AllGood") || !strings.Contains(out, "old-one") || !strings.Contains(out, "NotesOnly") {
		t.Fatalf("hide-ok output:\n%s", out)
	}
	if !strings.Contains(out, "2 ok hidden") || !strings.Contains(out, "2 ok") {
		t.Fatalf("hidden count missing:\n%s", out)
	}
	if len(run.Sections[0].Findings) != 2 {
		t.Fatal("HideOK changed the saved run")
	}
}

func TestScorePartsShown(t *testing.T) {
	sc := model.Score{Name: "www.example.com", Family: "pq-hybrid", Points: 60, Band: "alarm", Alarm: true,
		Reasons: []string{"Hybrid post-quantum key exchange X25519MLKEM768."},
		Parts: []model.Part{
			{Name: "key exchange", State: "pq", Detail: "X25519MLKEM768, TLSv1.3"},
			{Name: "certificate", State: "classical", Detail: "P-256"},
			{Name: "old crypto", State: "broken", Detail: "accepts TLSv1.0"},
		}}
	run := &model.Run{Version: "1.0.0", Command: "probe", Sections: []model.Section{{Title: "Probes", Findings: []model.Finding{Finding(sc)}}}}
	var pretty strings.Builder
	WritePretty(&pretty, run, Style{Width: 80})
	for _, want := range []string{"key exchange ✓ X25519MLKEM768, TLSv1.3", "certificate  ! P-256", "old crypto   ✗ accepts TLSv1.0"} {
		if !strings.Contains(pretty.String(), want) {
			t.Fatalf("pretty output lacks %q:\n%s", want, pretty.String())
		}
	}
	var plain strings.Builder
	Write(&plain, run)
	if want := "key exchange pq (X25519MLKEM768, TLSv1.3) · certificate classical (P-256) · old crypto broken (accepts TLSv1.0)"; !strings.Contains(plain.String(), want) {
		t.Fatalf("plain output lacks %q:\n%s", want, plain.String())
	}
}
