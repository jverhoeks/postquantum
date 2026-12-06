// Package gitsrc fetches a remote git repository into a temporary directory
// so a static check (deps, terraform) can read it. It runs the git binary:
// cloning needs git's transports and credential helpers, which the standard
// library does not have. Only the files the check reads are fetched.
package gitsrc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Repo is a fetched checkout. Close removes it.
type Repo struct {
	Dir    string
	URL    string // as given, with any credentials removed
	Ref    string // the branch or tag asked for, or "" for the default branch
	Commit string
}

// Close deletes the checkout.
func (r *Repo) Close() error {
	if r == nil || r.Dir == "" {
		return nil
	}
	return os.RemoveAll(r.Dir)
}

var scpLike = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^/\\-][^\s]*$`)

// IsRemote reports whether arg names a remote repository rather than a
// local path: https://, ssh://, git:// or user@host:path.
func IsRemote(arg string) bool {
	_, _, err := split(arg)
	return err == nil
}

// LooksRemote reports whether arg is shaped like a git URL, without
// checking that it is safe; Fetch does that and says what is wrong.
func LooksRemote(arg string) bool {
	url, _, _ := strings.Cut(arg, "#")
	low := strings.ToLower(url)
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "ssh://") ||
		strings.HasPrefix(low, "git://") || scpLike.MatchString(url)
}

// split separates URL#ref and checks both are safe to hand to git.
func split(arg string) (string, string, error) {
	url, ref, _ := strings.Cut(arg, "#")
	low := strings.ToLower(url)
	switch {
	case strings.HasPrefix(low, "https://"), strings.HasPrefix(low, "ssh://"), strings.HasPrefix(low, "git://"):
	case scpLike.MatchString(url):
	default:
		return "", "", errors.New("not a git URL (https://, ssh://, git:// or user@host:path)")
	}
	if strings.ContainsAny(url, " \t\r\n") || strings.HasPrefix(url, "-") {
		return "", "", errors.New("bad git URL")
	}
	if ref != "" && (strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\r\n:~^?*[\\") || strings.Contains(ref, "..")) {
		return "", "", fmt.Errorf("bad ref %q", ref)
	}
	return url, ref, nil
}

// Fetch makes a shallow, sparse clone of arg (URL, optionally #branch or
// #tag) that holds only the files matching patterns (gitignore style, such
// as "go.mod" or "*.tf"). An empty pattern list checks out everything.
// Hooks are off, and only the https, ssh and git transports are allowed.
func Fetch(ctx context.Context, arg string, patterns []string) (*Repo, error) {
	url, ref, err := split(arg)
	if err != nil {
		return nil, err
	}
	if _, err := exec.LookPath("git"); err != nil {
		return nil, errors.New("git is not installed; clone the repository and pass its directory")
	}
	dir, err := os.MkdirTemp("", "pqcheck-git-")
	if err != nil {
		return nil, err
	}
	repo := &Repo{Dir: dir, URL: Redact(url), Ref: ref}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	clone := []string{"clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet"}
	if len(patterns) > 0 {
		clone = append(clone, "--filter=blob:none", "--no-checkout")
	}
	if ref != "" {
		clone = append(clone, "--branch", ref)
	}
	clone = append(clone, "--", url, dir)
	if err := run(ctx, "", clone...); err != nil {
		repo.Close()
		return nil, err
	}
	if len(patterns) > 0 {
		set := append([]string{"sparse-checkout", "set", "--no-cone", "--"}, patterns...)
		if err := run(ctx, dir, set...); err != nil {
			repo.Close()
			return nil, err
		}
		if err := run(ctx, dir, "checkout", "--quiet"); err != nil {
			repo.Close()
			return nil, err
		}
	}
	if out, err := output(ctx, dir, "rev-parse", "HEAD"); err == nil {
		repo.Commit = strings.TrimSpace(out)
	}
	return repo, nil
}

// safety settings put before every git subcommand.
var safety = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "protocol.allow=never",
	"-c", "protocol.https.allow=always",
	"-c", "protocol.ssh.allow=always",
	"-c", "protocol.git.allow=always",
	"-c", "core.symlinks=false",
	"-c", "advice.detachedHead=false",
}

func command(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append(append([]string{}, safety...), args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_LFS_SKIP_SMUDGE=1",
	)
	return cmd
}

func run(ctx context.Context, dir string, args ...string) error {
	_, err := output(ctx, dir, args...)
	return err
}

func output(ctx context.Context, dir string, args ...string) (string, error) {
	var out, errb bytes.Buffer
	cmd := command(ctx, dir, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("git %s: %w", args[0], ctx.Err())
		}
		msg := strings.TrimSpace(errb.String())
		if i := strings.LastIndex(msg, "\n"); i >= 0 {
			msg = msg[i+1:]
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", args[0], Redact(msg))
	}
	return out.String(), nil
}

var userinfo = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/@\s]+@`)

// Redact removes user:token@ from URLs in s.
func Redact(s string) string {
	return userinfo.ReplaceAllString(s, "${1}[redacted]@")
}
