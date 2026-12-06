package probe

import (
	"bufio"
	"fmt"
	"strings"
)

// smtpReply is one SMTP response, possibly multi-line.
type smtpReply struct {
	Code  int
	Lines []string
}

func (r smtpReply) text() string { return clip(strings.Join(r.Lines, " / "), 200) }

// readSMTP reads one reply: "250-a", "250-b", "250 c". Lines are capped so a
// hostile server cannot make it buffer without limit.
func readSMTP(rd *bufio.Reader) (smtpReply, error) {
	var r smtpReply
	for i := 0; i < 100; i++ {
		// ReadSlice stops at the bufio buffer size, so a line without a
		// newline cannot grow without limit.
		raw, err := rd.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			return r, fmt.Errorf("SMTP line longer than %d bytes", rd.Size())
		}
		if err != nil {
			return r, err
		}
		line := strings.TrimRight(string(raw), "\r\n")
		if len(line) < 3 || len(line) > 1000 {
			return r, fmt.Errorf("malformed SMTP line %q", clip(line, 60))
		}
		// Exactly three digits: Atoi would also take "-10" or "+25".
		code := 0
		for _, c := range []byte(line[:3]) {
			if c < '0' || c > '9' {
				return r, fmt.Errorf("malformed SMTP line %q", clip(line, 60))
			}
			code = code*10 + int(c-'0')
		}
		r.Code = code
		rest := ""
		if len(line) > 4 {
			rest = line[4:]
		}
		r.Lines = append(r.Lines, rest)
		if len(line) == 3 || line[3] == ' ' {
			return r, nil
		}
		if line[3] != '-' {
			return r, fmt.Errorf("malformed SMTP line %q", clip(line, 60))
		}
	}
	return r, fmt.Errorf("SMTP reply has too many lines")
}
