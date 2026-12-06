package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

// An ssh-agent is asked for its identities and nothing else: the public
// keys and their comments. pqcheck never sends a sign request, so an agent
// that asks for approval per use (Secretive, 1Password) shows no prompt.

const (
	agentRequestIdentities = 11
	agentIdentitiesAnswer  = 12
	agentFailure           = 5
	maxAgentReply          = 256 * 1024
	maxAgentKeys           = 1000
)

// Agent is one ssh-agent socket to ask.
type Agent struct {
	Label string // SSH_AUTH_SOCK, Secretive, 1Password, or the path
	Path  string
}

// AgentShortcut maps --agent secretive and --agent 1password to their
// default sockets on this platform. Anything else is taken as a path.
func AgentShortcut(name string) (Agent, error) {
	home, _ := os.UserHomeDir()
	switch strings.ToLower(name) {
	case "secretive":
		if runtime.GOOS != "darwin" {
			return Agent{}, fmt.Errorf("--agent secretive works on macOS only")
		}
		return Agent{"Secretive", filepath.Join(home, "Library", "Containers", "com.maxgoedjen.Secretive.SecretAgent", "Data", "socket.ssh")}, nil
	case "1password", "op":
		if runtime.GOOS == "darwin" {
			return Agent{"1Password", filepath.Join(home, "Library", "Group Containers", "2BUA8C4S2Y.com.1password", "t", "agent.sock")}, nil
		}
		return Agent{"1Password", filepath.Join(home, ".1password", "agent.sock")}, nil
	case "", "none":
		return Agent{}, fmt.Errorf("--agent needs secretive, 1password, or a socket path")
	}
	p := expandHome(name, home)
	return Agent{agentLabel(p), p}, nil
}

// Agents lists the sockets to ask: SSH_AUTH_SOCK, each IdentityAgent in
// the ssh config in dir, then any named with --agent. Default paths inside
// other apps' containers are not opened unless named, because on macOS
// touching them can raise a privacy prompt.
func Agents(dir string, extra []Agent) []Agent {
	home, _ := os.UserHomeDir()
	if dir == "" {
		dir = filepath.Join(home, ".ssh")
	}
	var out []Agent
	seen := map[string]bool{}
	addAgent := func(a Agent) {
		if a.Path == "" || seen[a.Path] {
			return
		}
		seen[a.Path] = true
		out = append(out, a)
	}
	if s := os.Getenv("SSH_AUTH_SOCK"); s != "" {
		addAgent(Agent{"SSH_AUTH_SOCK", s})
	}
	if data, err := readSmall(filepath.Join(dir, "config"), maxKeyFile); err == nil {
		for _, p := range identityAgents(data, home) {
			addAgent(Agent{agentLabel(p), p})
		}
	}
	for _, a := range extra {
		addAgent(a)
	}
	return out
}

// identityAgents reads the IdentityAgent values from an ssh config. none
// and SSH_AUTH_SOCK are skipped; ~ and $VAR or ${VAR} are expanded.
func identityAgents(cfg []byte, home string) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(cfg))
	sc.Buffer(make([]byte, 64*1024), maxKeyFile+1)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := splitConfigLine(line)
		if !ok || !strings.EqualFold(key, "IdentityAgent") {
			continue
		}
		switch val {
		case "none", "SSH_AUTH_SOCK", "$SSH_AUTH_SOCK", "${SSH_AUTH_SOCK}":
			continue
		}
		val = os.Expand(val, func(k string) string {
			if k == "HOME" {
				return home
			}
			return os.Getenv(k)
		})
		out = append(out, expandHome(val, home))
	}
	return out
}

// splitConfigLine splits "Key value", "Key=value" or `Key "quoted value"`.
func splitConfigLine(line string) (string, string, bool) {
	i := strings.IndexAny(line, " \t=")
	if i <= 0 {
		return "", "", false
	}
	key := line[:i]
	val := strings.TrimLeft(line[i:], " \t")
	val = strings.TrimPrefix(val, "=")
	val = strings.TrimSpace(val)
	if len(val) >= 2 && val[0] == '"' {
		if j := strings.IndexByte(val[1:], '"'); j >= 0 {
			val = val[1 : 1+j]
		}
	} else if j := strings.IndexAny(val, " \t#"); j >= 0 {
		val = val[:j]
	}
	return key, val, val != ""
}

func expandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") && home != "" {
		return filepath.Join(home, p[2:])
	}
	return p
}

func agentLabel(p string) string {
	low := strings.ToLower(p)
	switch {
	case strings.Contains(low, "secretive"):
		return "Secretive"
	case strings.Contains(low, "1password"):
		return "1Password"
	}
	return DisplayPath(p)
}

// AgentKeys asks one agent for its identities and grades each public key.
// An agent that is locked or refuses returns no keys and an error.
func AgentKeys(ctx context.Context, a Agent) ([]model.SSHKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", a.Path)
	if err != nil {
		return nil, fmt.Errorf("not reachable: %s", dialText(err))
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write([]byte{0, 0, 0, 1, agentRequestIdentities}); err != nil {
		return nil, fmt.Errorf("write: %s", dialText(err))
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, fmt.Errorf("no answer: %s", dialText(err))
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxAgentReply {
		return nil, fmt.Errorf("answer of %d bytes", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, fmt.Errorf("short answer: %s", dialText(err))
	}
	ids, err := parseIdentities(body)
	if err != nil {
		return nil, err
	}
	where := "agent " + a.Label
	var keys []model.SSHKey
	for _, id := range ids {
		typ, _, ok := sshString(id.blob)
		if !ok {
			continue
		}
		k := keyFromBlob(a.Path, where, string(typ), id.blob, id.comment)
		k.Source = where
		keys = append(keys, k)
	}
	return keys, nil
}

type identity struct {
	blob    []byte
	comment string
}

// parseIdentities reads an SSH2_AGENT_IDENTITIES_ANSWER body.
func parseIdentities(b []byte) ([]identity, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("empty answer")
	}
	switch b[0] {
	case agentIdentitiesAnswer:
	case agentFailure:
		return nil, fmt.Errorf("the agent refused (locked?)")
	default:
		return nil, fmt.Errorf("unexpected answer type %d", b[0])
	}
	b = b[1:]
	if len(b) < 4 {
		return nil, fmt.Errorf("answer has no key count")
	}
	count := binary.BigEndian.Uint32(b)
	b = b[4:]
	if count > maxAgentKeys {
		return nil, fmt.Errorf("agent claims %d keys", count)
	}
	var out []identity
	for i := uint32(0); i < count; i++ {
		blob, rest, ok := sshString(b)
		if !ok {
			return out, fmt.Errorf("key %d is truncated", i+1)
		}
		comment, rest, ok := sshString(rest)
		if !ok {
			return out, fmt.Errorf("key %d comment is truncated", i+1)
		}
		out = append(out, identity{blob: blob, comment: cleanComment(comment)})
		b = rest
	}
	return out, nil
}

// cleanComment keeps a comment printable and short: it comes from the
// agent and goes to a terminal.
func cleanComment(b []byte) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return -1
		}
		return r
	}, string(b))
	return clipText(strings.TrimSpace(s), 80)
}

func clipText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func dialText(err error) string {
	if oe, ok := err.(*net.OpError); ok && oe.Err != nil {
		if se, ok := oe.Err.(*os.SyscallError); ok {
			return se.Err.Error()
		}
		return oe.Err.Error()
	}
	return err.Error()
}
