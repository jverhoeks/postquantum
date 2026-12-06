// Package report prints a run as plain text and decides the exit code.
package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

// Level maps a score onto the printed word.
// fail is an alarm. warn is a deadline or a platform limit that is not
// itself a broken protocol. watch is classical cryptography that still works.
func Level(s model.Score) string {
	if s.Alarm || s.Band == "alarm" {
		return "fail"
	}
	for _, r := range s.Reasons {
		low := strings.ToLower(r)
		if strings.Contains(low, "before chrome") || strings.Contains(low, "dies first") {
			return "warn"
		}
	}
	switch s.Band {
	case "good":
		return "ok"
	case "mixed":
		return "watch"
	case "":
		return "info"
	default:
		return "info"
	}
}

// ExitCode is 1 when any finding failed. With strict, a warn also returns 1.
func ExitCode(run *model.Run, strict bool) int {
	fail, warn := false, false
	walk := func(level string) {
		switch level {
		case "fail":
			fail = true
		case "warn":
			warn = true
		}
	}
	for _, sec := range run.Sections {
		for _, f := range sec.Findings {
			walk(f.Level)
		}
	}
	for _, s := range run.Scores {
		walk(Level(s))
	}
	if fail || (strict && warn) {
		return 1
	}
	return 0
}

// Write prints the run.
func Write(w io.Writer, run *model.Run) {
	fmt.Fprintf(w, "pqcheck %s  %s  %s\n", run.Version, run.Command, run.Time.UTC().Format(time.RFC3339))
	if len(run.Args) > 0 {
		fmt.Fprintf(w, "args  %s\n", strings.Join(run.Args, " "))
	}
	for _, sec := range run.Sections {
		fmt.Fprintf(w, "\n%s\n", sec.Title)
		for _, n := range sec.Notes {
			fmt.Fprintf(w, "  %s\n", n)
		}
		for _, f := range sec.Findings {
			fmt.Fprintf(w, "%-5s %s\n", f.Level, f.Subject)
			if f.Detail != "" {
				fmt.Fprintf(w, "      %s\n", f.Detail)
			}
		}
	}
	if len(run.Actions) > 0 {
		fmt.Fprintf(w, "\nactions\n")
		for _, a := range run.Actions {
			fmt.Fprintf(w, "  %s\n", a)
		}
	}
	if run.Summary != nil {
		fmt.Fprintf(w, "\nsummary  scores %d", run.Summary["scores"])
		for _, k := range []string{"alarm", "good", "mixed", "pq-hybrid", "pq-pure", "elliptic", "rsa", "old"} {
			if run.Summary[k] > 0 {
				fmt.Fprintf(w, "  %s %d", k, run.Summary[k])
			}
		}
		fmt.Fprintln(w)
	}
	if run.SavedTo != "" {
		fmt.Fprintf(w, "saved  %s\n", run.SavedTo)
	}
}

// Finding builds the line for a score.
func Finding(s model.Score) model.Finding {
	subject := s.Name
	if s.Family != "" {
		subject = fmt.Sprintf("%s  %s %d %s", s.Name, s.Family, s.Points, s.Band)
	}
	return model.Finding{
		Level:   Level(s),
		Code:    s.Family,
		Subject: subject,
		Detail:  strings.Join(s.Reasons, " "),
		Name:    s.Name,
		Points:  s.Points,
		Reasons: s.Reasons,
	}
}
