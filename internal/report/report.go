// Package report prints a run as plain text and decides the exit code.
package report

import (
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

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
			if len(f.Parts) > 0 {
				fmt.Fprintf(w, "      %s\n", PartsLine(f.Parts))
			}
			if f.Detail != "" {
				fmt.Fprintf(w, "      %s\n", f.Detail)
			}
		}
	}
	for _, t := range run.Tables {
		fmt.Fprintf(w, "\n%s\n", t.Title)
		if t.Note != "" {
			fmt.Fprintf(w, "  %s\n", t.Note)
		}
		widths := colWidths(t, 0)
		fmt.Fprintf(w, "  %s\n", padRow(t.Columns, widths))
		for _, r := range t.Rows {
			fmt.Fprintf(w, "  %s\n", padRow(r, widths))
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
		Parts:   s.Parts,
	}
}

// colWidths is the widest cell per column. With max > 0 the last column is
// clipped so a row fits in max runes.
func colWidths(t model.Table, max int) []int {
	widths := make([]int, len(t.Columns))
	for i, c := range t.Columns {
		widths[i] = utf8.RuneCountInString(c)
	}
	for _, r := range t.Rows {
		for i := 0; i < len(r) && i < len(widths); i++ {
			if n := utf8.RuneCountInString(r[i]); n > widths[i] {
				widths[i] = n
			}
		}
	}
	if max > 0 && len(widths) > 0 {
		used := 0
		for _, w := range widths[:len(widths)-1] {
			used += w + 2
		}
		if last := max - used; last >= 10 && widths[len(widths)-1] > last {
			widths[len(widths)-1] = last
		}
	}
	return widths
}

// padRow pads each cell to its column width; the last cell is clipped,
// not padded.
func padRow(cells []string, widths []int) string {
	var b strings.Builder
	for i, w := range widths {
		c := ""
		if i < len(cells) {
			c = cells[i]
		}
		if i == len(widths)-1 {
			if utf8.RuneCountInString(c) > w {
				c = clipRunes(c, w)
			}
			b.WriteString(c)
			break
		}
		b.WriteString(c)
		b.WriteString(strings.Repeat(" ", w-utf8.RuneCountInString(c)+2))
	}
	return strings.TrimRight(b.String(), " ")
}

// HideOK returns a copy of run without ok findings, for display. A section
// left with notes but no findings is dropped; one that never had findings
// keeps its notes. The saved record is not changed.
func HideOK(run *model.Run) *model.Run {
	out := *run
	out.Sections = nil
	for _, sec := range run.Sections {
		var keep []model.Finding
		for _, f := range sec.Findings {
			if f.Level != "ok" {
				keep = append(keep, f)
			}
		}
		if len(sec.Findings) > 0 && len(keep) == 0 {
			continue
		}
		sec.Findings = keep
		out.Sections = append(out.Sections, sec)
	}
	return &out
}

// PartsLine is the parts of a score on one line for the plain format, such
// as "key exchange pq (X25519MLKEM768, TLSv1.3) · certificate classical (P-384)".
func PartsLine(parts []model.Part) string {
	var out []string
	for _, pt := range parts {
		item := pt.Name + " " + pt.State
		if pt.Detail != "" {
			item += " (" + pt.Detail + ")"
		}
		out = append(out, item)
	}
	return strings.Join(out, " · ")
}
