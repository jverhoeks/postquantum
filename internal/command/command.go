// Package command wires the pqcheck subcommands to a saved run.
package command

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/jverhoeks/postquantum/internal/cloud"
	"github.com/jverhoeks/postquantum/internal/gen"
	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/probe"
	"github.com/jverhoeks/postquantum/internal/ready"
	"github.com/jverhoeks/postquantum/internal/report"
	"github.com/jverhoeks/postquantum/internal/save"
	"github.com/jverhoeks/postquantum/internal/scan"
	"github.com/jverhoeks/postquantum/internal/score"
	"github.com/jverhoeks/postquantum/internal/tf"
)

// Options are the flags shared by every command.
type Options struct {
	JSON    bool
	Strict  bool
	NoSave  bool
	SaveDir string
	Timeout time.Duration
	OpenSSL string
	Bundle  string
	SNI     string
	Private bool
	Public  bool
	Jobs    int // probes run at once; 0 means 8
	// Color is auto, always, never or plain (the classic line format).
	Color string
}

// NewRun starts a document. Passphrase arguments are redacted.
func NewRun(command string, args []string) *model.Run {
	host, _ := os.Hostname()
	return &model.Run{
		Tool:      "pqcheck",
		Version:   model.Version,
		Time:      time.Now().UTC(),
		Hostname:  host,
		Command:   command,
		Args:      redactArgs(args),
		GoVersion: runtime.Version(),
		Summary:   map[string]int{},
	}
}

// Finish stores the run and returns the process exit code.
func Finish(run *model.Run, opt Options) (int, error) {
	run.Summarize()
	path, err := save.Write(run, save.Dir(opt.SaveDir), opt.NoSave)
	if err != nil {
		return 2, err
	}
	run.SavedTo = path
	if opt.JSON {
		enc, err := json.MarshalIndent(run, "", "  ")
		if err != nil {
			return 2, err
		}
		os.Stdout.Write(append(enc, '\n'))
		if path != "" {
			fmt.Fprintf(os.Stderr, "saved %s\n", path)
		}
	} else if pretty, st := report.Decide(opt.Color, os.Stdout); pretty {
		report.WritePretty(os.Stdout, run, st)
	} else {
		report.Write(os.Stdout, run)
	}
	return report.ExitCode(run, opt.Strict), nil
}

func add(run *model.Run, title, level, subject, detail string) {
	i := section(run, title)
	run.Sections[i].Findings = append(run.Sections[i].Findings, model.Finding{
		Level: level, Subject: subject, Detail: detail,
	})
}

func note(run *model.Run, title, text string) {
	i := section(run, title)
	run.Sections[i].Notes = append(run.Sections[i].Notes, text)
}

func section(run *model.Run, title string) int {
	for i := range run.Sections {
		if run.Sections[i].Title == title {
			return i
		}
	}
	run.Sections = append(run.Sections, model.Section{Title: title})
	return len(run.Sections) - 1
}

func addScore(run *model.Run, title string, s model.Score) {
	if s.Name == "" && s.Family == "" && len(s.Reasons) == 0 {
		return
	}
	run.AddScore(s)
	i := section(run, title)
	run.Sections[i].Findings = append(run.Sections[i].Findings, report.Finding(s))
}

func catalog(run *model.Run) {
	note(run, "Context", "Key exchange comes first: TLS X25519MLKEM768 and SSH mlkem768x25519-sha256. Signatures are next: SSH ssh-mldsa44-ed25519, and ML-DSA for a private CA. Public web certificates are not ML-DSA yet.")
	note(run, "Context", "On 2 December 2026, NSA, ONCD, and CISA guidance was backed the same day by Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle.")
	note(run, "Context", "Chrome stops trusting public CA keys that use ECDSA P-256 on 15 March 2027. A leaf that expires earlier is a renewal warning. A certificate still valid that day, on a public chain, is a failure.")
	note(run, "Context", "Capability list checked "+ready.Checked+".")
	addItems(run, "AWS certificates you can create", ready.AWSCertDone())
	addItems(run, "AWS certificates and services that cannot do this yet", ready.AWSCertUnavailable())
	addItems(run, "AWS key exchange", ready.AWSKex())
	addItems(run, "Azure", ready.Azure())
}

func addItems(run *model.Run, title string, items []ready.Item) {
	for _, it := range items {
		level := "info"
		switch it.Status {
		case "done":
			level = "ok"
		case "opt-in":
			level = "watch"
		case "coming-soon", "unavailable":
			level = "warn"
		}
		add(run, title, level, it.Service+"  "+it.Status, it.Detail)
	}
}

// Doctor prints the capability list and what this OpenSSH client offers.
func Doctor(ctx context.Context, opt Options) *model.Run {
	run := NewRun("doctor", nil)
	catalog(run)
	client(ctx, run)
	return run
}

// SSHDir checks the client and the public keys in dir.
func SSHDir(ctx context.Context, dir string) *model.Run {
	run := NewRun("ssh", []string{dir})
	client(ctx, run)
	keys(run, dir)
	return run
}

// Workstation checks the SSH client, user keys, and local database config.
func Workstation(ctx context.Context, dir string, opt Options) *model.Run {
	run := NewRun("workstation", []string{dir})
	client(ctx, run)
	keys(run, dir)
	for _, d := range scan.DBConfigs(ctx) {
		run.Databases = append(run.Databases, d)
		addScore(run, "Databases", d.Score)
	}
	return run
}

// Server checks sshd, listeners, and local certificates.
func Server(ctx context.Context, opt Options) *model.Run {
	run := NewRun("server", nil)
	serverSSH(ctx, run)
	listeners(ctx, run, opt, true)
	certs(run, existing(defaultCertDirs()))
	for _, d := range scan.DBConfigs(ctx) {
		run.Databases = append(run.Databases, d)
		addScore(run, "Databases", d.Score)
	}
	return run
}

// Scan runs the workstation and server checks.
func Scan(ctx context.Context, dir string, opt Options) *model.Run {
	run := NewRun("scan", nil)
	client(ctx, run)
	keys(run, dir)
	serverSSH(ctx, run)
	listeners(ctx, run, opt, true)
	certs(run, existing(defaultCertDirs()))
	for _, d := range scan.DBConfigs(ctx) {
		run.Databases = append(run.Databases, d)
		addScore(run, "Databases", d.Score)
	}
	return run
}

func client(ctx context.Context, run *model.Run) {
	cfg, notes, err := scan.ClientSSH(ctx)
	if err != nil {
		add(run, "SSH client", "warn", "ssh", err.Error())
		return
	}
	for _, n := range notes {
		level := "info"
		if strings.Contains(n, "does not list") || strings.Contains(n, "not in this client") {
			level = "watch"
		}
		if strings.Contains(n, "can use the hybrid") {
			level = "ok"
		}
		add(run, "SSH client", level, "ssh", n)
	}
	level, detail, action := scan.OrderNote(cfg)
	add(run, "SSH client", level, "algorithm order", detail)
	if action != "" {
		run.Actions = append(run.Actions, action)
	}
}

func keys(run *model.Run, dir string) {
	got, notes, err := scan.SSHKeys(dir)
	for _, n := range notes {
		level := "info"
		if strings.Contains(n, "@openssh.com") {
			level = "fail"
		}
		if strings.Contains(n, "holds a private key") {
			level = "warn"
		}
		add(run, "SSH keys", level, "keys", n)
	}
	if err != nil {
		add(run, "SSH keys", "warn", "keys", err.Error())
		return
	}
	for _, k := range got {
		run.SSHKeys = append(run.SSHKeys, k)
		addScore(run, "SSH keys", k.Score)
	}
	if len(got) == 0 {
		add(run, "SSH keys", "info", "keys", "No public keys found. Generate one with: pqcheck gen ssh")
	}
}

func serverSSH(ctx context.Context, run *model.Run) {
	cfg, hostKeys, notes := scan.SSHD(ctx)
	for _, n := range notes {
		level := "info"
		if strings.Contains(n, "will not start") || strings.Contains(n, "@openssh.com") {
			level = "fail"
		}
		if strings.Contains(n, "No hybrid host key") {
			level = "watch"
		}
		add(run, "SSH server", level, "sshd", n)
	}
	if len(cfg) > 0 {
		level, detail, action := scan.OrderNote(map[string]string{
			"kexalgorithms":     firstCfg(cfg, "kexalgorithms"),
			"hostkeyalgorithms": firstCfg(cfg, "hostkeyalgorithms"),
		})
		add(run, "SSH server", level, "sshd algorithms", detail)
		if action != "" {
			run.Actions = append(run.Actions, action)
		}
	}
	for _, k := range hostKeys {
		run.SSHKeys = append(run.SSHKeys, k)
		addScore(run, "SSH server", k.Score)
	}
}

func firstCfg(cfg map[string]string, key string) string {
	if v := cfg[key]; v != "" {
		return v
	}
	return cfg[strings.ToLower(key)]
}

func listeners(ctx context.Context, run *model.Run, opt Options, doProbe bool) {
	ls, err := scan.Listeners(ctx)
	if err != nil {
		add(run, "Listeners", "info", "lsof", err.Error())
		return
	}
	run.Listeners = ls
	probed := 0
	for _, ln := range ls {
		label := fmt.Sprintf("%s pid %s %s", ln.Process, ln.PID, ln.Address)
		if ln.Service != "" {
			label += " " + ln.Service
		}
		add(run, "Listeners", "info", label, "")
		if !doProbe || probed >= 8 {
			continue
		}
		target := scan.ProbeTarget(ln.Port)
		if target == "" {
			continue
		}
		probed++
		pctx, cancel := context.WithTimeout(ctx, opt.Timeout)
		h, err := probe.One(pctx, target, probeOpt(opt, false))
		cancel()
		if err != nil {
			add(run, "Listeners", "warn", target, err.Error())
			continue
		}
		absorb(run, h)
	}
}

func certs(run *model.Run, paths []string) {
	if len(paths) == 0 {
		add(run, "Certificates", "info", "paths", "No certificate files were given. Pass a file or directory, or use pqcheck roots for the trust store.")
		return
	}
	got, notes, err := scan.CertFiles(paths)
	for _, n := range notes {
		add(run, "Certificates", "info", "file", n)
	}
	if err != nil {
		add(run, "Certificates", "warn", "certs", err.Error())
	}
	for _, c := range got {
		run.AddCert(c)
		addScore(run, "Certificates", c.Score)
	}
}

// Certs scores certificate files.
func Certs(paths []string) *model.Run {
	run := NewRun("certs", paths)
	certs(run, paths)
	return run
}

// Roots surveys trust anchors, or the chain of a target.
func Roots(ctx context.Context, args []string, opt Options) *model.Run {
	run := NewRun("roots", args)
	if len(args) == 0 {
		got, notes, err := scan.TrustStore(ctx, opt.OpenSSL)
		for _, n := range notes {
			note(run, "Trust store", n)
		}
		if err != nil {
			add(run, "Trust store", "warn", "roots", err.Error())
		}
		hist(run, got)
		for _, c := range got {
			run.AddCert(c)
			if c.P256 || c.Score.Alarm {
				addScore(run, "Trust store", c.Score)
			}
		}
		return run
	}
	for _, a := range args {
		if st, err := os.Stat(a); err == nil && !st.IsDir() {
			got, notes, _ := scan.CertFiles([]string{a})
			for _, n := range notes {
				note(run, "Roots", n)
			}
			if len(got) > 20 {
				for i := range got {
					if !got[i].P256 {
						got[i].PEM = ""
					}
				}
			}
			hist(run, got)
			for _, c := range got {
				run.AddCert(c)
				if c.P256 || len(got) <= 20 {
					addScore(run, "Roots", c.Score)
				}
			}
			continue
		}
		h, err := probe.One(ctx, a, probeOpt(opt, true))
		if err != nil {
			add(run, "Roots", "warn", a, err.Error())
			continue
		}
		absorb(run, h)
		if h.Anchor != "" {
			add(run, "Roots", "info", h.Target+" anchor", h.Anchor)
		}
	}
	return run
}

func hist(run *model.Run, certs []model.CertRecord) {
	by := map[string]int{}
	for _, c := range certs {
		key := c.Family
		if c.Curve != "" {
			key = c.Family + " " + c.Curve
		} else if c.Bits > 0 {
			key = fmt.Sprintf("%s %d", c.Family, c.Bits)
		}
		by[key]++
	}
	var parts []string
	for k, n := range by {
		parts = append(parts, fmt.Sprintf("%s %d", k, n))
	}
	note(run, "Trust store", fmt.Sprintf("%d roots. PEM is kept for P-256 roots. Other roots keep the subject, curve, and fingerprint. %s", len(certs), strings.Join(parts, ", ")))
}

// Probe checks remote targets.
func Probe(ctx context.Context, targets []string, opt Options) *model.Run {
	run := NewRun("probe", targets)
	if len(targets) == 0 {
		add(run, "Probes", "warn", "probe", "Give at least one target.")
		return run
	}
	var list []string
	for _, raw := range targets {
		mx, n, ok, err := probe.ExpandMX(ctx, raw)
		switch {
		case !ok:
			list = append(list, raw)
		case err != nil:
			add(run, "Probes", "warn", raw, err.Error())
		default:
			if n != "" {
				add(run, "Probes", "info", raw, n)
			}
			list = append(list, mx...)
		}
	}

	type result struct {
		h   model.Handshake
		err error
	}
	results := make([]result, len(list))
	jobs := opt.Jobs
	if jobs <= 0 {
		jobs = 8
	}
	sem := make(chan struct{}, jobs)
	var wg sync.WaitGroup
	var prog *report.Progress
	if len(list) > 0 && opt.Color != "plain" && report.IsTerminal(os.Stderr) {
		prog = report.NewProgress(os.Stderr, "probing", len(list))
	}
	for i, raw := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i] = result{model.Handshake{Target: raw}, ctx.Err()}
				return
			}
			defer func() { <-sem }()
			h, err := probe.One(ctx, raw, probeOpt(opt, true))
			results[i] = result{h, err}
			if prog != nil {
				prog.Step(raw)
			}
		}()
	}
	wg.Wait()
	if prog != nil {
		prog.Done()
	}

	// run is not safe for concurrent use, so results are absorbed here in
	// the order the targets were given.
	for i, r := range results {
		h := r.h
		if r.err != nil {
			if h.Target == "" {
				h.Target = list[i]
			}
			add(run, "Probes", "warn", h.Target, r.err.Error())
			if h.Score.Name != "" {
				absorb(run, h)
			}
			continue
		}
		absorb(run, h)
		if h.Mode == "ssh" {
			add(run, "Probes", "info", h.Target, "The host key was not compared with known_hosts. Authentication was not attempted.")
		}
	}
	return run
}

func absorb(run *model.Run, h model.Handshake) {
	run.Handshakes = append(run.Handshakes, h)
	addScore(run, "Probes", h.Score)
	for _, c := range h.Certs {
		run.AddCert(c)
	}
	switch {
	case len(h.MissingIssuers) > 0:
		add(run, "Probes", "warn", h.Target+" chain", "The server does not send the intermediate "+strings.Join(h.MissingIssuers, ", ")+
			". Browsers fill the gap, but many other clients (curl, Java, Go, OpenSSL-based tools) fail to verify. Serve the full chain, such as fullchain.pem.")
	case len(h.Fetched) > 0 && !h.VerifyOK:
		add(run, "Probes", "info", h.Target+" issuer", "Fetched "+strings.Join(h.Fetched, " ")+" and the chain still does not verify.")
	}
}

func probeOpt(opt Options, legacy bool) probe.Options {
	t := opt.Timeout
	if t <= 0 {
		t = 10 * time.Second
	}
	return probe.Options{
		Timeout: t,
		OpenSSL: opt.OpenSSL,
		Bundle:  opt.Bundle,
		SNI:     opt.SNI,
		Private: opt.Private,
		Legacy:  legacy,
		Groups:  legacy,
	}
}

// Terraform scores AWS and Azure encryption settings in .tf files.
func Terraform(path string) *model.Run {
	if path == "" {
		path = "."
	}
	run := NewRun("terraform", []string{path})
	note(run, "Terraform", "Static read of .tf files. Nothing is applied. A non-literal value is not evaluated.")
	hits, err := tf.ScanDir(path)
	if err != nil {
		add(run, "Terraform", "warn", path, err.Error())
		return run
	}
	gaps := map[string]int{}
	for _, h := range hits {
		run.Terraform = append(run.Terraform, h)
		addScore(run, "Terraform", h.Score)
		if g := ready.Gap(h.Type); g != "" {
			gaps[h.Type]++
		}
	}
	if len(hits) == 0 {
		add(run, "Terraform", "info", path, "No AWS or Azure encryption settings found.")
	}
	for typ, n := range gaps {
		add(run, "Not available yet", "warn", fmt.Sprintf("%s (%d)", typ, n), ready.Gap(typ))
	}
	return run
}

// CloudStatus prints the provider capability list. It does not call a cloud API.
func CloudStatus() *model.Run {
	run := NewRun("cloud-status", nil)
	catalog(run)
	return run
}

// CloudAWS prints the capability list, then a capped read of the default region.
func CloudAWS(ctx context.Context) *model.Run {
	run := NewRun("cloud-aws", nil)
	addItems(run, "AWS certificates you can create", ready.AWSCertDone())
	addItems(run, "AWS certificates and services that cannot do this yet", ready.AWSCertUnavailable())
	addItems(run, "AWS key exchange", ready.AWSKex())
	res, notes := cloud.AWS(ctx)
	for _, n := range notes {
		add(run, "AWS inventory", "info", "aws", n)
	}
	for _, r := range res {
		run.Cloud = append(run.Cloud, r)
		addScore(run, "AWS inventory", r.Score)
	}
	return run
}

// CloudAzure prints the Azure list, then a capped read when az is logged in.
func CloudAzure(ctx context.Context) *model.Run {
	run := NewRun("cloud-azure", nil)
	addItems(run, "Azure", ready.Azure())
	res, notes := cloud.Azure(ctx)
	for _, n := range notes {
		level := "info"
		if strings.Contains(n, "not installed") {
			level = "warn"
		}
		add(run, "Azure inventory", level, "az", n)
	}
	for _, r := range res {
		run.Cloud = append(run.Cloud, r)
		addScore(run, "Azure inventory", r.Score)
	}
	return run
}

func defaultCertDirs() []string {
	return []string{
		"/etc/letsencrypt/live",
		"/etc/nginx",
		"/usr/local/etc/nginx",
		"/opt/homebrew/etc/nginx",
	}
}

func existing(paths []string) []string {
	var out []string
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

func redactArgs(args []string) []string {
	var out []string
	skip := false
	for _, a := range args {
		if skip {
			out = append(out, "[redacted]")
			skip = false
			continue
		}
		if a == "--passphrase" {
			out = append(out, a)
			skip = true
			continue
		}
		if strings.HasPrefix(a, "--passphrase=") {
			out = append(out, "--passphrase=[redacted]")
			continue
		}
		out = append(out, redactURL(a))
	}
	return out
}

// GenSSH writes a key and prints config built from this machine's ssh -Q.
func GenSSH(opt gen.SSHOptions) (*model.Run, error) {
	run := NewRun("gen-ssh", []string{"--type", opt.Type})
	res, err := gen.SSH(opt)
	if err != nil {
		return run, err
	}
	if res.Key.Type != "" {
		run.SSHKeys = append(run.SSHKeys, res.Key)
	}
	for _, n := range res.Notes {
		note(run, "SSH key", n)
	}
	add(run, "SSH key", "ok", res.PublicPath, "Public key written. The private key was not copied into this report.")
	return run, nil
}

// GenCert writes a private certificate and scores the public certificate.
func GenCert(opt gen.CertOptions) (*model.Run, error) {
	run := NewRun("gen-cert", []string{"--alg", opt.Alg, "--cn", opt.CN})
	res, err := gen.Cert(opt)
	if err != nil {
		return run, err
	}
	res.Cert.Score = score.CertScore(res.Cert, false, res.Cert.NotAfter, time.Now())
	run.AddCert(res.Cert)
	addScore(run, "Certificate", res.Cert.Score)
	for _, n := range res.Notes {
		note(run, "Certificate", n)
	}
	return run, nil
}

func redactURL(s string) string {
	if !strings.Contains(s, "://") || !strings.Contains(s, "@") {
		return s
	}
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return s
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		return scheme + "://[redacted]@" + rest[i+1:]
	}
	return s
}
