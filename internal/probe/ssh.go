package probe

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// SSHDebug is the negotiated SSH session and what the server offered.
type SSHDebug struct {
	Kex           string
	HostKey       string
	Cipher        string
	Software      string
	ServerOffered []string
	ClientOffered []string
	Negotiated    bool
}

// ParseSSHDebug reads ssh -vv output.
// The peer proposal is the block after "peer server KEXINIT proposal"
// and before the next debug1 line. A later debug2 repeat is ignored.
func ParseSSHDebug(text string) SSHDebug {
	var d SSHDebug
	section := ""
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		if strings.Contains(l, "remote software version ") {
			d.Software = strings.TrimSpace(l[strings.Index(l, "remote software version ")+len("remote software version "):])
		}
		switch {
		case strings.Contains(l, "local client KEXINIT proposal"):
			section = "client"
			continue
		case strings.Contains(l, "peer server KEXINIT proposal"):
			section = "server"
			continue
		case strings.HasPrefix(l, "debug1:") && section != "":
			section = ""
		}
		if strings.HasPrefix(l, "debug1: kex: algorithm:") {
			d.Kex = strings.TrimSpace(strings.TrimPrefix(l, "debug1: kex: algorithm:"))
			d.Negotiated = d.Kex != ""
		}
		if strings.HasPrefix(l, "debug1: kex: host key algorithm:") {
			d.HostKey = strings.TrimSpace(strings.TrimPrefix(l, "debug1: kex: host key algorithm:"))
		}
		if strings.HasPrefix(l, "debug1: kex: server->client cipher:") {
			rest := strings.TrimSpace(strings.TrimPrefix(l, "debug1: kex: server->client cipher:"))
			if i := strings.Index(rest, " "); i >= 0 {
				rest = rest[:i]
			}
			d.Cipher = rest
		}
		if section == "" || !strings.HasPrefix(l, "debug2: ") {
			continue
		}
		body := strings.TrimPrefix(l, "debug2: ")
		kind, list, ok := strings.Cut(body, ":")
		if !ok {
			continue
		}
		kind = strings.TrimSpace(kind)
		switch kind {
		case "KEX algorithms", "host key algorithms", "ciphers ctos", "ciphers stoc":
			items := splitCSV(list)
			if section == "server" {
				d.ServerOffered = append(d.ServerOffered, items...)
			}
			if section == "client" && kind == "KEX algorithms" {
				d.ClientOffered = append(d.ClientOffered, items...)
			}
		}
	}
	return d
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func probeSSH(ctx context.Context, t Target, timeout time.Duration) (model.Handshake, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// -F none: the user's ssh config is not read, so a ProxyCommand,
	// ProxyJump, or Match exec cannot run and every machine offers the
	// same client defaults.
	args := []string{
		"-vv",
		"-F", "none",
		"-p", strconv.Itoa(t.Port),
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "PreferredAuthentications=none",
		"-o", "IdentityAgent=none",
		"-o", "IdentitiesOnly=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "ConnectTimeout=" + strconv.Itoa(connectSeconds(timeout)),
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "CheckHostIP=no",
		"-T",
		"--",
		"pqcheck@" + t.Host,
	}
	cmd := exec.CommandContext(cctx, "ssh", args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	_ = cmd.Run()
	text := buf.String()
	d := ParseSSHDebug(text)
	h := model.Handshake{
		Target:         t.Display,
		Host:           t.Host,
		Port:           t.Port,
		Mode:           "ssh",
		Protocol:       "SSH",
		Cipher:         d.Cipher,
		Group:          d.Kex,
		HostKey:        d.HostKey,
		RemoteSoftware: d.Software,
		ServerAlgos:    d.ServerOffered,
		ClientAlgos:    d.ClientOffered,
	}
	if !d.Negotiated {
		msg := clip(text, 400)
		if msg == "" {
			msg = "ssh produced no key-exchange line"
		}
		return h, fmt.Errorf("ssh probe failed: %s", msg)
	}
	old := score.OldSSHAlgos(d.ServerOffered)
	if d.HostKey != "" {
		old = append(old, score.OldSSHAlgos([]string{d.HostKey})...)
	}
	h.AcceptsOld = unique(old)
	return h, nil
}

func connectSeconds(timeout time.Duration) int {
	sec := int(timeout.Seconds())
	if sec < 1 {
		sec = 1
	}
	return sec
}

func unique(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
