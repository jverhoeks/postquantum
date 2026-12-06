package report

import (
	"os"
	"strconv"
)

// IsTerminal reports whether f is a character device such as a terminal.
func IsTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// Decide picks the layout and colours for stdout. mode is auto, always,
// never or plain. auto uses the terminal layout only on a terminal and
// honours NO_COLOR and TERM=dumb. plain is the classic line format.
func Decide(mode string, out *os.File) (pretty bool, st Style) {
	st.Width = TermWidth(out)
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		st.Width = c
	}
	switch mode {
	case "plain":
		return false, st
	case "always":
		st.Color = true
		return true, st
	case "never":
		return IsTerminal(out), st
	}
	if !IsTerminal(out) {
		return false, st
	}
	st.Color = os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	return true, st
}
