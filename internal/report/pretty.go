package report

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/jverhoeks/postquantum/internal/model"
)

// Style controls the terminal layout.
type Style struct {
	Color bool // ANSI colours
	Width int  // columns; 0 means 100
	// HideOK leaves out ok findings. They still count in the verdict.
	HideOK bool
}

const (
	reset  = "\x1b[0m"
	bold   = "\x1b[1m"
	dim    = "\x1b[2m"
	red    = "\x1b[31m"
	green  = "\x1b[32m"
	yellow = "\x1b[33m"
	blue   = "\x1b[34m"
	cyan   = "\x1b[36m"
	orange = "\x1b[38;5;208m"
	bgRed  = "\x1b[41;97;1m"
	bgYel  = "\x1b[43;30;1m"
	bgBlue = "\x1b[44;97;1m"
	bgGrn  = "\x1b[42;30;1m"
)

type levelLook struct {
	icon, word, color string
}

var looks = map[string]levelLook{
	"fail":  {"✗", "FAIL", red},
	"warn":  {"!", "WARN", yellow},
	"watch": {"◐", "WATCH", blue},
	"ok":    {"✓", "OK", green},
	"info":  {"·", "INFO", dim},
}

func look(level string) levelLook {
	if l, ok := looks[level]; ok {
		return l
	}
	return looks["info"]
}

var familyColor = map[string]string{
	"pq-pure":   green + bold,
	"pq-hybrid": green,
	"elliptic":  yellow,
	"rsa":       orange,
	"old":       red,
}

type pen struct {
	w     io.Writer
	color bool
	width int
}

func (p pen) c(code, s string) string {
	if !p.color || code == "" || s == "" {
		return s
	}
	return code + s + reset
}

func (p pen) line(format string, a ...any) { fmt.Fprintf(p.w, format+"\n", a...) }

// WritePretty prints the run for a person at a terminal: a verdict first,
// then each section with icons and score bars, then what needs attention.
func WritePretty(w io.Writer, run *model.Run, st Style) {
	p := pen{w: w, color: st.Color, width: st.Width}
	if p.width <= 0 {
		p.width = 100
	}
	if p.width > 120 {
		p.width = 120
	}
	if p.width < 60 {
		p.width = 60
	}
	counts := map[string]int{}
	var attention []model.Finding
	for _, sec := range run.Sections {
		for _, f := range sec.Findings {
			counts[f.Level]++
			if f.Level == "fail" || f.Level == "warn" {
				attention = append(attention, f)
			}
		}
	}

	// Header and verdict.
	p.line("%s %s %s %s %s", p.c(bold+cyan, "pqcheck"), p.c(dim, run.Version), p.c(dim, "·"), p.c(bold, run.Command), p.c(dim, "· "+run.Time.UTC().Format("2006-01-02 15:04 UTC")))
	if len(run.Args) > 0 {
		p.line("%s", p.c(dim, clipRunes(strings.Join(run.Args, " "), p.width)))
	}
	p.line("")
	p.verdict(counts)
	if st.HideOK && counts["ok"] > 0 {
		p.line("%s", p.c(dim, fmt.Sprintf("%d ok hidden (--hide-ok)", counts["ok"])))
	}
	p.readiness(run)

	if st.HideOK {
		run = HideOK(run)
	}
	for _, sec := range run.Sections {
		p.line("")
		rule := p.width - utf8.RuneCountInString(sec.Title) - 4
		if rule < 3 {
			rule = 3
		}
		p.line("%s %s", p.c(bold, "── "+sec.Title), p.c(dim, strings.Repeat("─", rule)))
		for _, n := range sec.Notes {
			p.wrap(n, "  "+p.c(dim, "›")+" ", "    ", dim)
		}
		for _, f := range sec.Findings {
			p.finding(f)
		}
	}

	for _, t := range run.Tables {
		p.table(t)
	}

	if len(attention) > 0 {
		p.line("")
		p.line("%s", p.c(bold, "Needs attention"))
		for _, f := range attention {
			l := look(f.Level)
			name := first(f.Name, f.Subject)
			why := f.Detail
			if len(f.Reasons) > 0 {
				why = pickReason(f.Reasons)
			}
			head := fmt.Sprintf("  %s %s", p.c(l.color+bold, l.icon), p.c(bold, name))
			room := p.width - 6 - utf8.RuneCountInString(name)
			if why != "" && room > 20 {
				head += "  " + p.c(dim, clipRunes(why, room))
			}
			p.line("%s", head)
		}
	}

	if len(run.Actions) > 0 {
		p.line("")
		p.line("%s", p.c(bold, "Next steps"))
		for i, a := range run.Actions {
			num := fmt.Sprintf("%2d.", i+1)
			p.wrap(a, "  "+p.c(cyan, num)+" ", "      ", "")
		}
	}

	if run.SavedTo != "" {
		p.line("")
		p.line("%s %s", p.c(dim, "saved"), p.c(dim, run.SavedTo))
	}
}

// table prints a compact list under a section rule: a dim header, then
// one row per item, the last column clipped to the width.
func (p pen) table(t model.Table) {
	p.line("")
	rule := p.width - utf8.RuneCountInString(t.Title) - 4
	if rule < 3 {
		rule = 3
	}
	p.line("%s %s", p.c(bold, "── "+t.Title), p.c(dim, strings.Repeat("─", rule)))
	if t.Note != "" {
		p.wrap(t.Note, "  "+p.c(dim, "›")+" ", "    ", dim)
	}
	widths := colWidths(t, p.width-2)
	p.line("  %s", p.c(dim+bold, padRow(t.Columns, widths)))
	for _, r := range t.Rows {
		cells := make([]string, len(r))
		copy(cells, r)
		line := padRow(cells, widths)
		if len(cells) > 0 && p.color && len(t.Columns) > 0 && t.Columns[0] == "ID" {
			// Dim the ID column only; widths are counted before colouring.
			id := cells[0]
			line = p.c(dim, id) + line[len(id):]
		}
		p.line("  %s", line)
	}
}

func (p pen) verdict(counts map[string]int) {
	label, bg := " ✓ READY ", bgGrn
	switch {
	case counts["fail"] > 0:
		label, bg = " ✗ ACTION NEEDED ", bgRed
	case counts["warn"] > 0:
		label, bg = " ! REVIEW ", bgYel
	case counts["watch"] > 0:
		label, bg = " ◐ CLASSICAL CRYPTO IN USE ", bgBlue
	case counts["ok"] == 0:
		label, bg = " · NOTHING SCORED ", bgBlue
	}
	if !p.color {
		label = "[" + strings.TrimSpace(label) + "]"
	}
	var parts []string
	for _, lv := range []string{"fail", "warn", "watch", "ok", "info"} {
		if n := counts[lv]; n > 0 {
			l := look(lv)
			parts = append(parts, p.c(l.color, fmt.Sprintf("%s %d %s", l.icon, n, strings.ToLower(l.word))))
		}
	}
	p.line("%s  %s", p.c(bg, label), strings.Join(parts, p.c(dim, "  ")))
}

// readiness shows how many scored items already use post-quantum crypto,
// and the families of the rest.
func (p pen) readiness(run *model.Run) {
	if run.Summary == nil || run.Summary["scores"] == 0 {
		return
	}
	total := run.Summary["scores"]
	pq := run.Summary["pq-hybrid"] + run.Summary["pq-pure"]
	color := red
	switch {
	case pq == total:
		color = green
	case pq > 0:
		color = yellow
	}
	bar := p.bar(pq*100/total, 20, color)
	var fams []string
	for _, k := range []string{"pq-pure", "pq-hybrid", "elliptic", "rsa", "old"} {
		if n := run.Summary[k]; n > 0 {
			fams = append(fams, p.c(familyColor[k], fmt.Sprintf("%s %d", k, n)))
		}
	}
	p.line("%s %s %s  %s", p.c(dim, "post-quantum"), bar, p.c(bold, fmt.Sprintf("%d/%d", pq, total)), strings.Join(fams, p.c(dim, " · ")))
}

func (p pen) bar(pct, cells int, color string) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	full := pct * cells / 100
	if pct > 0 && full == 0 {
		full = 1
	}
	return p.c(color, strings.Repeat("█", full)) + p.c(dim, strings.Repeat("░", cells-full))
}

func (p pen) finding(f model.Finding) {
	l := look(f.Level)
	tag := p.c(l.color+bold, fmt.Sprintf("%s %-5s", l.icon, l.word))
	indent := "          "
	if f.Code != "" && f.Name != "" {
		// A score: name on the left, family, bar and points on the right.
		right := fmt.Sprintf("%-9s %s %3d", f.Code, strings.Repeat(" ", 10), f.Points)
		rightW := utf8.RuneCountInString(right)
		nameW := utf8.RuneCountInString(f.Name)
		gap := p.width - 10 - nameW - rightW
		if gap < 2 {
			gap = 2
		}
		fam := p.c(familyColor[f.Code], fmt.Sprintf("%-9s", f.Code))
		p.line("  %s %s%s%s %s %s", tag, p.c(bold, f.Name), strings.Repeat(" ", gap), fam, p.bar(f.Points, 10, l.color), p.c(l.color+bold, fmt.Sprintf("%3d", f.Points)))
		for _, pt := range f.Parts {
			pl := partLook(pt.State)
			lead := indent + fmt.Sprintf("%-13s", pt.Name) + p.c(pl.color+bold, pl.icon) + " "
			p.wrap(pt.Detail, lead, indent+strings.Repeat(" ", 15), pl.color)
		}
		if len(f.Parts) > 0 && len(f.Reasons) > 0 {
			p.line("")
		}
		for _, r := range f.Reasons {
			p.wrap(r, indent+p.bullet(reasonKind(r))+" ", indent+"  ", "")
		}
		return
	}
	p.line("  %s %s", tag, p.c(bold, f.Subject))
	if f.Detail != "" {
		p.wrap(f.Detail, indent, indent, "")
	}
}

// wrap prints text word-wrapped to the width. lead starts the first line
// and hang the rest; both may hold colour codes, so their width is counted
// without them.
func (p pen) wrap(text, lead, hang, color string) {
	room := p.width - visible(hang)
	if room < 30 {
		room = 30
	}
	prefix := lead
	for _, ln := range wrapWords(text, room) {
		p.line("%s%s", prefix, p.c(color, ln))
		prefix = hang
	}
}

func wrapWords(text string, width int) []string {
	words := strings.Fields(text)
	var lines []string
	cur := ""
	for _, w := range words {
		switch {
		case cur == "":
			cur = w
		case utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(w) <= width:
			cur += " " + w
		default:
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// visible counts the runes of s outside ANSI escape sequences.
func visible(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case esc:
			if r == 'm' {
				esc = false
			}
		case r == '\x1b':
			esc = true
		default:
			n++
		}
	}
	return n
}

func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// Reason kinds, for the bullet in front of each reason.
const (
	kindBad = iota
	kindCaution
	kindGood
	kindNeutral
)

var reasonKeys = []struct {
	kind int
	keys []string
}{
	{kindBad, []string{"still accepts", "no forward secrecy", "no post-quantum half", "is expired", "too small", "are broken", "plaintext", "old signature", "old construction", "without starttls", "is an error"}},
	{kindCaution, []string{"dies first", "before chrome", "outside chrome", "tls 1.2", "classical", "quantum-vulnerable", "covers", "not a known", "not openssh", "cannot present"}},
	{kindGood, []string{"hybrid post-quantum", "pure post-quantum", "post-quantum groups", "post-quantum key", "ml-kem-1024", "ml-dsa"}},
}

// reasonKind sorts a reason into bad, caution, good or neutral.
func reasonKind(r string) int {
	low := strings.ToLower(r)
	for _, rk := range reasonKeys {
		for _, k := range rk.keys {
			if strings.Contains(low, k) {
				return rk.kind
			}
		}
	}
	return kindNeutral
}

func (p pen) bullet(kind int) string {
	switch kind {
	case kindBad:
		return p.c(red+bold, "✗")
	case kindCaution:
		return p.c(yellow, "!")
	case kindGood:
		return p.c(green, "✓")
	}
	return p.c(dim, "•")
}

// pickReason chooses the reason that best explains a fail or warn: the
// first bad one, else the first caution, else the first.
func pickReason(reasons []string) string {
	for _, want := range []int{kindBad, kindCaution} {
		for _, r := range reasons {
			if reasonKind(r) == want {
				return r
			}
		}
	}
	return reasons[0]
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// partLook is the icon and colour for a part state.
func partLook(state string) levelLook {
	switch state {
	case "pq", "ok":
		return levelLook{"✓", state, green}
	case "broken":
		return levelLook{"✗", state, red}
	default:
		return levelLook{"!", state, yellow}
	}
}
