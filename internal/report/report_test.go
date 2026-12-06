package report

import (
	"strings"
	"testing"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

func TestLevel(t *testing.T) {
	cases := []struct {
		s    model.Score
		want string
	}{
		{model.Score{Band: "good"}, "ok"},
		{model.Score{Band: "mixed"}, "watch"},
		{model.Score{Band: "alarm"}, "fail"},
		{model.Score{Band: "good", Alarm: true}, "fail"},
		{model.Score{Band: "mixed", Reasons: []string{"Expires before Chrome drops it."}}, "warn"},
		{model.Score{}, "info"},
	}
	for _, c := range cases {
		if got := Level(c.s); got != c.want {
			t.Errorf("Level(%+v) = %s, want %s", c.s, got, c.want)
		}
	}
}

func TestExitCode(t *testing.T) {
	warn := &model.Run{Sections: []model.Section{{Findings: []model.Finding{{Level: "warn"}}}}}
	fail := &model.Run{Scores: []model.Score{{Band: "alarm"}}}
	ok := &model.Run{Scores: []model.Score{{Band: "good"}, {Band: "mixed"}}}
	for _, c := range []struct {
		run    *model.Run
		strict bool
		want   int
	}{
		{ok, false, 0}, {ok, true, 0},
		{warn, false, 0}, {warn, true, 1},
		{fail, false, 1}, {fail, true, 1},
	} {
		if got := ExitCode(c.run, c.strict); got != c.want {
			t.Errorf("ExitCode(strict=%v) = %d, want %d", c.strict, got, c.want)
		}
	}
}

// The text layout is what people read and grep, so it is pinned here.
func TestWriteGolden(t *testing.T) {
	s := model.Score{Name: "example.test:443", Family: "pq-hybrid", Points: 95, Band: "good", Reasons: []string{"X25519MLKEM768.", "TLS 1.3."}}
	run := &model.Run{
		Version: "1.0.0",
		Command: "probe",
		Time:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Args:    []string{"example.test"},
		Sections: []model.Section{{
			Title:    "TLS",
			Notes:    []string{"a note"},
			Findings: []model.Finding{Finding(s), {Level: "info", Subject: "bare"}},
		}},
		Actions: []string{"do a thing"},
		Summary: map[string]int{"scores": 1, "good": 1, "pq-hybrid": 1},
		SavedTo: "out/run.json",
	}
	var b strings.Builder
	Write(&b, run)
	want := `pqcheck 1.0.0  probe  2026-01-02T03:04:05Z
args  example.test

TLS
  a note
ok    example.test:443  pq-hybrid 95 good
      X25519MLKEM768. TLS 1.3.
info  bare

actions
  do a thing

summary  scores 1  good 1  pq-hybrid 1
saved  out/run.json
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}
