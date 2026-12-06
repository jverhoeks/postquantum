//go:build !(darwin || linux || freebsd || openbsd || netbsd)

package report

import "os"

// TermWidth is unknown on this platform.
func TermWidth(*os.File) int { return 0 }
