package probe

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// smtpReply is one SMTP response, possibly multi-line.
type smtpReply struct {
	Code  int
	Lines []string
}

func (r smtpReply) text() string { return clip(strings.Join(r.Lines, " / "), 200) }

// smtpPreflight reads the greeting and the EHLO capabilities before
// openssl runs. s_client prints the same "Didn't find STARTTLS" whether the
// server lacks STARTTLS or rejected us (554 at greeting, 550 on EHLO), so
// only a 250 EHLO reply without STARTTLS counts as plaintext.
//
// offers is true when STARTTLS is advertised. err is set when the server
// refused the session or did not speak SMTP. Nothing is sent after EHLO
// except QUIT.
func smtpPreflight(ctx context.Context, host string, port int, timeout time.Duration) (offers bool, err error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	rd := bufio.NewReader(conn)

	greet, err := readSMTP(rd)
	if err != nil {
		return false, fmt.Errorf("no SMTP greeting: %w", err)
	}
	if greet.Code != 220 {
		return false, fmt.Errorf("the server refused the session at greeting: %d %s", greet.Code, greet.text())
	}
	name := ehloName()
	if name == "" {
		name = "mail.example.com" // same default as openssl s_client
	}
	if _, err := fmt.Fprintf(conn, "EHLO %s\r\n", name); err != nil {
		return false, err
	}
	ehlo, err := readSMTP(rd)
	if err != nil {
		return false, fmt.Errorf("no EHLO reply: %w", err)
	}
	_, _ = conn.Write([]byte("QUIT\r\n"))
	if ehlo.Code != 250 {
		return false, fmt.Errorf("the server refused EHLO %s: %d %s. Set PQCHECK_EHLO to a name it accepts", name, ehlo.Code, ehlo.text())
	}
	for _, l := range ehlo.Lines {
		if strings.EqualFold(strings.Fields(l + " x")[0], "STARTTLS") {
			return true, nil
		}
	}
	return false, nil
}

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
