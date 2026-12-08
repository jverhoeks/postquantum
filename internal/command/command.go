// Package command wires the pqcheck subcommands to a saved run.
package command

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jverhoeks/postquantum/internal/cloud"
	"github.com/jverhoeks/postquantum/internal/deps"
	"github.com/jverhoeks/postquantum/internal/gen"
	"github.com/jverhoeks/postquantum/internal/gitsrc"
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
	// Agents are extra ssh-agent sockets named with --agent.
	Agents []string
	// HideOK leaves ok findings out of the terminal output. The saved
	// record and --json keep them.
	HideOK bool
	// Region, Profile and Services scope cloud aws. Empty Region falls
	// back to AWS_REGION, AWS_DEFAULT_REGION, then the CLI config.
	Region   string
	Profile  string
	Services []string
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
		st.HideOK = opt.HideOK
		report.WritePretty(os.Stdout, run, st)
	} else if opt.HideOK {
		report.Write(os.Stdout, report.HideOK(run))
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
	note(run, "Context", "ECDSA P-256 is a failure on a leaf, a CA, a key exchange, an SSH host key, and a key algorithm. P-384 is the interim classical curve. X25519 and Ed25519 stay mixed. Chrome also stops trusting public P-256 CA keys on 15 March 2027.")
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
func SSHDir(ctx context.Context, dir string, opt Options) *model.Run {
	run := NewRun("ssh", []string{dir})
	client(ctx, run)
	keys(ctx, run, dir, opt)
	return run
}

// Workstation checks the SSH client, user keys, and local database config.
func Workstation(ctx context.Context, dir string, opt Options) *model.Run {
	run := NewRun("workstation", []string{dir})
	client(ctx, run)
	keys(ctx, run, dir, opt)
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
	keys(ctx, run, dir, opt)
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

func keys(ctx context.Context, run *model.Run, dir string, opt Options) {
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
		k.Source = "file"
		run.SSHKeys = append(run.SSHKeys, k)
		addScore(run, "SSH keys", k.Score)
	}
	if len(got) == 0 {
		add(run, "SSH keys", "info", "keys", "No public keys found. Generate one with: pqcheck gen ssh")
	}
	agentKeys(ctx, run, dir, opt)
	if t, ok := keyTable(run.SSHKeys); ok {
		run.Tables = append(run.Tables, t)
	}
}

// agentKeys lists the keys loaded in each ssh-agent. A key already found
// in a file is not scored twice; the table shows both places.
func agentKeys(ctx context.Context, run *model.Run, dir string, opt Options) {
	var extra []scan.Agent
	for _, name := range opt.Agents {
		a, err := scan.AgentShortcut(name)
		if err != nil {
			add(run, "SSH agent", "warn", "--agent", err.Error())
			continue
		}
		extra = append(extra, a)
	}
	agents := scan.Agents(dir, extra)
	if len(agents) == 0 {
		add(run, "SSH agent", "info", "agent", "No ssh-agent found: SSH_AUTH_SOCK is not set and the ssh config names no IdentityAgent. Name one with --agent secretive, --agent 1password or --agent PATH.")
		return
	}
	have := map[string]bool{}
	for _, k := range run.SSHKeys {
		if k.Fingerprint != "" {
			have[k.Fingerprint] = true
		}
	}
	for _, a := range agents {
		ks, err := scan.AgentKeys(ctx, a)
		if err != nil {
			add(run, "SSH agent", "info", "agent "+a.Label, "Could not list keys: "+err.Error()+". The agent may be locked, stopped, or need approval.")
			continue
		}
		if len(ks) == 0 {
			add(run, "SSH agent", "info", "agent "+a.Label, "No keys loaded, or the agent is locked.")
			continue
		}
		fresh := 0
		for _, k := range ks {
			run.SSHKeys = append(run.SSHKeys, k)
			if have[k.Fingerprint] {
				continue
			}
			have[k.Fingerprint] = true
			fresh++
			addScore(run, "SSH agent", k.Score)
		}
		if fresh < len(ks) {
			add(run, "SSH agent", "info", "agent "+a.Label, fmt.Sprintf("%d key(s) loaded; %d also in a key file, scored once.", len(ks), len(ks)-fresh))
		}
	}
}

// keyTable lists every key without a post-quantum signature, worst first,
// with a short ID (the start of the SHA-256 fingerprint), a name and where
// it lives. The same key in a file and an agent is one row.
func keyTable(keys []model.SSHKey) (model.Table, bool) {
	type row struct {
		id, name, key string
		where         []string
		points        int
	}
	var rows []*row
	byFP := map[string]*row{}
	for _, k := range keys {
		if k.Score.Family == "pq-hybrid" || k.Score.Family == "pq-pure" {
			if !k.Experimental {
				continue
			}
		}
		where := keyWhere(k)
		if r, ok := byFP[k.Fingerprint]; ok && k.Fingerprint != "" {
			r.where = append(r.where, where)
			if r.name == "" || r.name == "-" {
				r.name = keyLabel(k)
			}
			continue
		}
		r := &row{id: shortID(k.Fingerprint), name: keyLabel(k), key: keySize(k), where: []string{where}, points: k.Score.Points}
		rows = append(rows, r)
		if k.Fingerprint != "" {
			byFP[k.Fingerprint] = r
		}
	}
	if len(rows) == 0 {
		return model.Table{}, false
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].points != rows[j].points {
			return rows[i].points < rows[j].points
		}
		return rows[i].where[0] < rows[j].where[0]
	})
	t := model.Table{
		Title:   "Keys to update",
		Note:    "Every SSH key without a post-quantum signature, worst first. ID is the start of the SHA-256 fingerprint. Replace RSA and old keys; keep Ed25519 beside a new hybrid key: pqcheck gen ssh",
		Columns: []string{"ID", "Name", "Key", "Path"},
	}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{r.id, r.name, r.key, strings.Join(r.where, ", ")})
	}
	return t, true
}

func shortID(fp string) string {
	id := strings.TrimPrefix(fp, "SHA256:")
	if len(id) > 10 {
		id = id[:10]
	}
	if id == "" {
		return "-"
	}
	return id
}

// keyLabel names a key: the agent's comment, the file name without .pub,
// or the comment on an authorized_keys line.
func keyLabel(k model.SSHKey) string {
	if strings.HasPrefix(k.Source, "agent") || strings.HasPrefix(filepath.Base(k.Path), "authorized_keys") {
		if k.Comment != "" {
			return k.Comment
		}
		return "-"
	}
	return strings.TrimSuffix(filepath.Base(k.Path), ".pub")
}

func keyWhere(k model.SSHKey) string {
	if strings.HasPrefix(k.Source, "agent") {
		return k.Source
	}
	if k.Score.Where != "" {
		return strings.TrimSuffix(k.Score.Where, " (private key, no .pub)")
	}
	return scan.DisplayPath(k.Path)
}

func keySize(k model.SSHKey) string {
	t := strings.TrimPrefix(k.Type, "ssh-")
	t = strings.TrimSuffix(t, "@openssh.com")
	t = strings.TrimPrefix(t, "ecdsa-sha2-")
	if k.Bits > 0 && !strings.Contains(t, "ed25519") && !strings.Contains(t, "nistp") {
		t += fmt.Sprintf(" %d", k.Bits)
	}
	return t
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
func Terraform(ctx context.Context, path string) *model.Run {
	if path == "" {
		path = "."
	}
	run := NewRun("terraform", []string{gitsrc.Redact(path)})
	note(run, "Terraform", "Static read of .tf files. Nothing is applied. A non-literal value is not evaluated.")
	dir, done, ok := source(ctx, run, "Terraform", path, []string{"*.tf"})
	if !ok {
		return run
	}
	defer done()
	hits, err := tf.ScanDir(dir)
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

// CloudAWS grades the live resources in one region, then lists the
// capability rows for the services those resources belong to. When the
// inventory finds nothing, every row is listed.
func CloudAWS(ctx context.Context, opt Options) *model.Run {
	run := NewRun("cloud-aws", nil)
	res, notes := cloud.AWS(ctx, cloud.AWSOptions{Region: opt.Region, Profile: opt.Profile, Services: opt.Services})
	sections := []struct {
		title string
		items []ready.Item
	}{
		{"AWS certificates you can create", ready.AWSCertDone()},
		{"AWS certificates and services that cannot do this yet", ready.AWSCertUnavailable()},
		{"AWS key exchange", ready.AWSKex()},
	}
	have := map[string]bool{}
	for _, r := range res {
		have[r.Kind] = true
	}
	hidden := 0
	for _, s := range sections {
		items := s.items
		if len(res) > 0 {
			items = ready.InUse(s.items, have)
			hidden += len(s.items) - len(items)
		}
		addItems(run, s.title, items)
	}
	if hidden > 0 {
		notes = append(notes, fmt.Sprintf("%d capability rows are left out because no resource of that service was found here.", hidden))
	}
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

var depSection = map[string]string{
	"go": "Go", "npm": "Node.js and npm", "node": "Node.js and npm",
	"pypi": "Python", "cargo": "Rust",
	"maven": "Java", "java": "Java",
	"nuget": ".NET", "dotnet": ".NET",
	"composer": "PHP", "php": "PHP",
}

// Deps grades the crypto libraries and runtimes pinned in lockfiles.
func Deps(ctx context.Context, path string) *model.Run {
	if path == "" {
		path = "."
	}
	run := NewRun("deps", []string{gitsrc.Redact(path)})
	note(run, "Dependencies", "Reads go.mod, package-lock.json, package.json engines, .nvmrc, Cargo.lock, poetry.lock, uv.lock, pdm.lock, Pipfile.lock, pinned requirements*.txt, gradle.lockfile, pom.xml, build.gradle, libs.versions.toml, packages.lock.json, .NET project files, global.json, composer.lock and composer.json. Nothing is installed or resolved: a pom.xml version inherited from a parent or BOM is not seen.")
	note(run, "Dependencies", "A library in a lockfile is not proof the code uses it, and an unknown library is not graded. Support table checked "+deps.AsOf+".")
	dir, done, ok := source(ctx, run, "Dependencies", path, deps.Patterns())
	if !ok {
		return run
	}
	defer done()
	rep, err := deps.Scan(ctx, dir)
	if err != nil {
		add(run, "Dependencies", "warn", scan.DisplayPath(path), err.Error())
		return run
	}
	for _, s := range rep.Skipped {
		add(run, "Dependencies", "info", "skipped", s)
	}
	if len(rep.Files) == 0 {
		add(run, "Dependencies", "info", scan.DisplayPath(path), "No lockfiles found.")
		return run
	}
	add(run, "Dependencies", "info", fmt.Sprintf("%d file(s)", len(rep.Files)), strings.Join(rep.Files, ", "))
	if len(rep.Results) == 0 {
		add(run, "Dependencies", "info", "no crypto libraries", "None of the libraries in the support table are pinned here.")
	}
	t := model.Table{
		Title:   "Dependencies to update",
		Note:    "Presence is not use. Only a security floor (warn) changes the exit code, and only with --strict.",
		Columns: []string{"Package", "Version", "Need", "File"},
	}
	for _, r := range rep.Results {
		title := depSection[r.Eco]
		if title == "" {
			title = "Dependencies"
		}
		add(run, title, r.Level, r.Name+" "+r.Version+"  "+r.File, r.Detail+" Source: "+r.Source)
		if r.Level == "watch" || r.Level == "warn" {
			t.Rows = append(t.Rows, []string{r.Name, r.Version, r.Need, r.File})
		}
	}
	if len(t.Rows) > 0 {
		run.Tables = append(run.Tables, t)
	}
	return run
}

// source resolves path to a directory to read. A git URL (https://,
// ssh://, git:// or user@host:path, with an optional #branch or #tag) is
// fetched as a shallow, sparse clone holding only the files that match
// patterns, and removed when done is called. A local path is used as is.
func source(ctx context.Context, run *model.Run, title, path string, patterns []string) (string, func(), bool) {
	if _, err := os.Stat(path); err == nil || !gitsrc.LooksRemote(path) {
		return path, func() {}, true
	}
	repo, err := gitsrc.Fetch(ctx, path, patterns)
	if err != nil {
		add(run, title, "warn", gitsrc.Redact(path), err.Error())
		return "", nil, false
	}
	what := repo.URL
	if repo.Ref != "" {
		what += " #" + repo.Ref
	}
	if repo.Commit != "" {
		what += " at " + shortCommit(repo.Commit)
	}
	note(run, title, "Repository "+what+": shallow clone of the matching files only, deleted after the run. Paths are relative to the repository root.")
	return repo.Dir, func() { repo.Close() }, true
}

func shortCommit(c string) string {
	if len(c) > 12 {
		return c[:12]
	}
	return c
}
