package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jverhoeks/postquantum/internal/command"
	"github.com/jverhoeks/postquantum/internal/gen"
	"github.com/jverhoeks/postquantum/internal/model"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	opt, rest, err := parseGlobals(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(rest) == 0 {
		usage()
		os.Exit(2)
	}
	// --timeout bounds each network step (dial, handshake, legacy try,
	// cloud call). There is no whole-run deadline, so many targets or
	// listeners all get probed. Ctrl-C stops the run.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code, err := dispatch(ctx, opt, rest)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		if code == 0 {
			code = 2
		}
	}
	os.Exit(code)
}

func dispatch(ctx context.Context, opt command.Options, args []string) (int, error) {
	switch args[0] {
	case "help", "-h", "--help":
		usage()
		return 0, nil
	case "version", "--version":
		fmt.Printf("pqcheck %s %s %s/%s\n", model.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0, nil
	case "doctor":
		return command.Finish(command.Doctor(ctx, opt), opt)
	case "workstation":
		dir := ""
		if len(args) > 1 {
			dir = args[1]
		}
		return command.Finish(command.Workstation(ctx, dir, opt), opt)
	case "server":
		return command.Finish(command.Server(ctx, opt), opt)
	case "scan":
		dir := ""
		if len(args) > 1 {
			dir = args[1]
		}
		return command.Finish(command.Scan(ctx, dir, opt), opt)
	case "probe":
		targets, err := probeTargets(args[1:], os.Stdin)
		if err != nil {
			return 2, err
		}
		if len(targets) == 0 {
			return 2, fmt.Errorf("probe needs at least one target, or -f FILE")
		}
		return command.Finish(command.Probe(ctx, targets, opt), opt)
	case "ssh":
		dir := ""
		if len(args) > 1 {
			dir = args[1]
		}
		return command.Finish(command.SSHDir(ctx, dir, opt), opt)
	case "certs":
		return command.Finish(command.Certs(args[1:]), opt)
	case "roots":
		return command.Finish(command.Roots(ctx, args[1:], opt), opt)
	case "terraform":
		path := "."
		if len(args) > 1 {
			path = args[1]
		}
		return command.Finish(command.Terraform(ctx, path), opt)
	case "deps":
		path := "."
		if len(args) > 1 {
			path = args[1]
		}
		return command.Finish(command.Deps(ctx, path), opt)
	case "cloud":
		if len(args) < 2 {
			return 2, fmt.Errorf("cloud needs status, aws, or azure")
		}
		switch args[1] {
		case "status":
			return command.Finish(command.CloudStatus(), opt)
		case "aws":
			return command.Finish(command.CloudAWS(ctx, opt), opt)
		case "azure":
			return command.Finish(command.CloudAzure(ctx), opt)
		default:
			return 2, fmt.Errorf("unknown cloud command %q", args[1])
		}
	case "gen":
		return genCmd(args[1:], opt)
	default:
		usage()
		return 2, fmt.Errorf("unknown command %q", args[0])
	}
}

func genCmd(args []string, opt command.Options) (int, error) {
	if len(args) == 0 {
		return 2, fmt.Errorf("gen needs ssh or cert")
	}
	switch args[0] {
	case "ssh":
		o, err := sshFlags(args[1:])
		if err != nil {
			return 2, err
		}
		run, err := command.GenSSH(o)
		if err != nil {
			return 2, err
		}
		return command.Finish(run, opt)
	case "cert":
		o, err := certFlags(args[1:])
		if err != nil {
			return 2, err
		}
		o.OpenSSL = opt.OpenSSL
		run, err := command.GenCert(o)
		if err != nil {
			return 2, err
		}
		return command.Finish(run, opt)
	default:
		return 2, fmt.Errorf("gen needs ssh or cert")
	}
}

func sshFlags(args []string) (gen.SSHOptions, error) {
	var o gen.SSHOptions
	var no bool
	for i := 0; i < len(args); i++ {
		take := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", args[i])
			}
			i++
			return args[i], nil
		}
		switch args[i] {
		case "--type":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Type = v
		case "--name":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Name = v
		case "--out":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Out = v
		case "--comment":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Comment = v
		case "--passphrase":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Passphrase = v
		case "--no-passphrase":
			no = true
		case "--force":
			o.Force = true
		default:
			return o, fmt.Errorf("unknown flag %s", args[i])
		}
	}
	o.NoPassphrase = no
	return o, nil
}

func certFlags(args []string) (gen.CertOptions, error) {
	var o gen.CertOptions
	for i := 0; i < len(args); i++ {
		take := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", args[i])
			}
			i++
			return args[i], nil
		}
		switch args[i] {
		case "--alg":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Alg = v
		case "--cn":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.CN = v
		case "--san":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.SANs = append(o.SANs, v)
		case "--days":
			v, err := take()
			if err != nil {
				return o, err
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				return o, fmt.Errorf("bad --days %q", v)
			}
			o.Days = n
		case "--ca":
			o.CA = true
		case "--ca-cert":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.CACert = v
		case "--ca-key":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.CAKey = v
		case "--usage":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Usage = v
		case "--name":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Name = v
		case "--out":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Out = v
		case "--passphrase":
			v, err := take()
			if err != nil {
				return o, err
			}
			o.Passphrase = v
		case "--no-passphrase":
			o.NoPassphrase = true
		case "--force":
			o.Force = true
		default:
			return o, fmt.Errorf("unknown flag %s", args[i])
		}
	}
	return o, nil
}

func colorMode(v string) (string, error) {
	switch v {
	case "auto", "always", "never", "plain":
		return v, nil
	}
	return "", fmt.Errorf("--color takes auto, always, never or plain, not %q", v)
}

func setCloud(opt *command.Options, flag, v string) {
	switch flag {
	case "--region":
		opt.Region = v
	case "--profile":
		opt.Profile = v
	case "--services":
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				opt.Services = append(opt.Services, s)
			}
		}
	}
}

func parseGlobals(args []string) (command.Options, []string, error) {
	opt := command.Options{Timeout: 10 * time.Second}
	var rest []string
	take := func(i int) (string, int, error) {
		if i+1 >= len(args) {
			return "", i, fmt.Errorf("%s needs a value", args[i])
		}
		return args[i+1], i + 1, nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			opt.JSON = true
		case a == "--no-color":
			opt.Color = "never"
		case a == "--plain":
			opt.Color = "plain"
		case a == "--color":
			v, ni, err := take(i)
			if err != nil {
				return opt, nil, err
			}
			i = ni
			if opt.Color, err = colorMode(v); err != nil {
				return opt, nil, err
			}
		case strings.HasPrefix(a, "--color="):
			var err error
			if opt.Color, err = colorMode(strings.TrimPrefix(a, "--color=")); err != nil {
				return opt, nil, err
			}
		case a == "--strict":
			opt.Strict = true
		case a == "--hide-ok" || a == "--only-issues":
			opt.HideOK = true
		case a == "--no-save":
			opt.NoSave = true
		case a == "--public":
			opt.Public = true
		case a == "--private":
			opt.Private = true
		case a == "--help" || a == "-h":
			rest = append(rest, "help")
		case a == "--region" || a == "--profile" || a == "--services":
			v, ni, err := take(i)
			if err != nil {
				return opt, nil, err
			}
			i = ni
			setCloud(&opt, a, v)
		case strings.HasPrefix(a, "--region=") || strings.HasPrefix(a, "--profile=") || strings.HasPrefix(a, "--services="):
			k, v, _ := strings.Cut(a, "=")
			setCloud(&opt, k, v)
		case a == "--save-dir":
			v, ni, err := take(i)
			if err != nil {
				return opt, nil, err
			}
			i = ni
			opt.SaveDir = v
		case strings.HasPrefix(a, "--save-dir="):
			opt.SaveDir = strings.TrimPrefix(a, "--save-dir=")
		case a == "--timeout":
			v, ni, err := take(i)
			if err != nil {
				return opt, nil, err
			}
			i = ni
			d, err := parseTimeout(v)
			if err != nil {
				return opt, nil, err
			}
			opt.Timeout = d
		case strings.HasPrefix(a, "--timeout="):
			d, err := parseTimeout(strings.TrimPrefix(a, "--timeout="))
			if err != nil {
				return opt, nil, err
			}
			opt.Timeout = d
		case a == "--openssl":
			v, ni, err := take(i)
			if err != nil {
				return opt, nil, err
			}
			i = ni
			opt.OpenSSL = v
		case a == "--bundle":
			v, ni, err := take(i)
			if err != nil {
				return opt, nil, err
			}
			i = ni
			opt.Bundle = v
		case a == "--jobs" || strings.HasPrefix(a, "--jobs="):
			v := strings.TrimPrefix(a, "--jobs=")
			if a == "--jobs" {
				nv, ni, err := take(i)
				if err != nil {
					return opt, nil, err
				}
				v, i = nv, ni
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 64 {
				return opt, nil, fmt.Errorf("--jobs must be 1 to 64, got %q", v)
			}
			opt.Jobs = n
		case a == "--agent":
			v, ni, err := take(i)
			if err != nil {
				return opt, nil, err
			}
			i = ni
			opt.Agents = append(opt.Agents, v)
		case strings.HasPrefix(a, "--agent="):
			opt.Agents = append(opt.Agents, strings.TrimPrefix(a, "--agent="))
		case a == "--sni":
			v, ni, err := take(i)
			if err != nil {
				return opt, nil, err
			}
			i = ni
			opt.SNI = v
		default:
			rest = append(rest, a)
		}
	}
	return opt, rest, nil
}

// maxTargets caps a targets file so a wrong file does not start a scan of
// thousands of hosts.
const maxTargets = 1000

// probeTargets reads the probe arguments. -f FILE (or -f - or a bare - for stdin) adds
// one target per line. Blank lines and text after # are ignored.
func probeTargets(args []string, stdin io.Reader) ([]string, error) {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		var path string
		switch {
		case a == "-f" || a == "--file":
			if i+1 >= len(args) {
				return nil, fmt.Errorf("%s needs a file, or - for stdin", a)
			}
			i++
			path = args[i]
		case strings.HasPrefix(a, "--file="):
			path = strings.TrimPrefix(a, "--file=")
		case a == "-":
			path = "-"
		default:
			out = append(out, a)
			continue
		}
		var r io.Reader
		if path == "-" {
			r = stdin
		} else {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			r = f
		}
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line, _, _ := strings.Cut(sc.Text(), "#")
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			out = append(out, line)
			if len(out) > maxTargets {
				return nil, fmt.Errorf("more than %d targets", maxTargets)
			}
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return out, nil
}

func parseTimeout(v string) (time.Duration, error) {
	if strings.ContainsAny(v, "hms") {
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("bad timeout %q", v)
		}
		return d, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("bad timeout %q", v)
	}
	return time.Duration(n) * time.Second, nil
}

func usage() {
	fmt.Fprint(os.Stderr, `pqcheck  post-quantum readiness for SSH, TLS, certificates, and cloud config

Usage:
  pqcheck doctor
  pqcheck version
  pqcheck workstation [ssh-dir]
  pqcheck server
  pqcheck scan
  pqcheck probe TARGET... [-f FILE|-]
  pqcheck ssh [DIR]
  pqcheck certs [PATH...]
  pqcheck roots [TARGET|FILE...]
  pqcheck terraform [PATH|GIT-URL]
  pqcheck deps [PATH|GIT-URL]   (Go, npm, Python, Rust, Java, .NET, PHP)
  pqcheck cloud status|azure
  pqcheck cloud aws [--region R] [--profile P] [--services s3,elbv2,...]
  pqcheck gen ssh [--type mldsa44-ed25519|ed25519|ecdsa-p384|rsa-4096]
  pqcheck gen cert [--alg mldsa65|mldsa44|mldsa87|ec-p384|ec-p521|rsa-3072|rsa-4096]

Global flags:
  --json --strict --no-save --save-dir DIR --timeout 10s
  --openssl PATH --bundle FILE --sni NAME --public --private
  --jobs 8 (probes at once)
  --color auto|always|never  --no-color  --plain (classic line format)
  --hide-ok (leave compliant results out; the saved JSON keeps them)

Targets:
  https://host  ssh://host  tls://host:port  smtp://host  smtps://host
  postgres://host  mysql://host  redis://host  rediss://host
  mongodb://host  mssql://host  mqtts://host  host  host:443
  mx://domain (each MX on port 25, STARTTLS)
  host:22 is rejected. Use ssh://host.

Scores are pq-hybrid, pq-pure, elliptic, rsa, or old. Old protocols, and a service that still
accepts them, are alarms even when the live handshake is modern.
ECDSA P-256 is an error: a leaf, a CA, a key exchange, an SSH host key, and a
key algorithm. P-384 is the interim classical curve. X25519 and Ed25519 are
mixed, not alarms. A new P-256 key is refused. Public ACM, load balancers,
API Gateway, and CloudFront cannot present an ML-DSA certificate yet.
Private CA, KMS, and IAM Roles Anywhere can.

GIT-URL is https://, ssh://, git:// or user@host:path, with an optional
#branch or #tag. deps and terraform fetch only the files they read, with
the git binary and your usual git credentials, into a temporary directory.

cloud aws grades the live resources in one region: elbv2 (ALB/NLB listeners),
elb (classic), acm, acm-pca, kms, s3, cloudfront (global), apigateway, rds
(Aurora, RDS, DocumentDB), vpn, transfer, opensearch. The region is --region,
else AWS_REGION, AWS_DEFAULT_REGION, then ~/.aws/config. It uses the AWS SDK
and the usual credentials (env, profile, SSO, roles). Calls are read-only.

Every command writes pqcheck-data/<time>-<command>.json unless --no-save.
The archive stores public certificates and findings. It refuses a private key.
Exit 0 unless a finding is fail. --strict also exits 1 on warn. Usage errors exit 2.
`)
}
