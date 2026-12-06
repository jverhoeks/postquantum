//go:build darwin || linux || freebsd || openbsd || netbsd

package report

import (
	"os"
	"syscall"
	"unsafe"
)

// TermWidth is the column count of the terminal on f, or 0.
func TermWidth(f *os.File) int {
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		return 0
	}
	return int(ws.Col)
}
