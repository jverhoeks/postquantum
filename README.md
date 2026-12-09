# pqcheck

## Post-quantum news timeline

**Updated 9 December 2026.** The December announcements concern three different developments: published lattice research, private AI-assisted findings about deployed cryptography, and planned changes to public certificate trust. The labs have kept the affected algorithms and attack costs private. Their statement gives no basis for declaring a particular deployed curve broken. [Joint statement from OpenAI and Anthropic](https://openai.com/index/joint-statement-recent-advances-cryptography/)

| Date | What happened |
| --- | --- |
| 13 Aug 2024 | NIST finalized ML-KEM for establishing shared secrets and ML-DSA and SLH-DSA for signatures. A TLS service can migrate its key exchange while its certificate chain still uses classical signatures. [NIST standards announcement](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards) |
| 31 Mar 2026 | Google Quantum AI and collaborators published lower estimates for the resources a future fault-tolerant quantum computer would need to attack elliptic-curve cryptography. The result was a circuit cost estimate. [Google Research](https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/) |
| 22 May 2026 | Apple published its corecrypto implementations of ML-KEM and ML-DSA alongside machine-checked proofs of conformance to the NIST specifications. This gives independent reviewers both the production code and the evidence Apple used to validate it. [Apple Security Research](https://security.apple.com/blog/formal-verification-corecrypto/) |
| 30 Nov–1 Dec 2026 | Anthropic published four papers, including a theoretical advance concerning a lattice problem underlying standardized PQC. The UK National Cyber Security Centre reviewed the implications and retained its migration guidance. [NCSC assessment](https://www.ncsc.gov.uk/sites/default/files/2026-12/NCSC-statement-on-recent-post-quantum-cryptography-research_0.pdf) |
| 1 Dec | IBM described PQC capabilities already available in its z17, LinuxONE 5 and Power11 systems, including secure boot. For operators, firmware signatures are a separate migration task from the TLS connections those machines serve. [IBM deployment update](https://newsroom.ibm.com/blog-ibm-advances-post-quantum-protections-for-clients) |
| 2 Dec | After private disclosures by AI companies, NSA urged operators and suppliers of US national security systems to accelerate PQC migration immediately. ONCD, NSA and CISA assessed the immediate risk to deployed systems as limited. [NSA advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) · [Joint assessment](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/) |
| 2 Dec | Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle jointly endorsed faster adoption of NIST’s PQC standards. AWS also reported that a majority of its API endpoints already supported PQC and that it was accelerating the remaining rollout. For a particular endpoint, the negotiated key exchange still depends on the client. [Industry statement](https://openai.com/index/joint-statement-post-quantum-cryptography/) · [AWS Security Team](https://aws.amazon.com/blogs/security/accelerating-the-adoption-of-post-quantum-cryptography/) |
| 2 Dec | In a separate hardware experiment, Quantinuum reported running a fault-tolerant logical computation with a GPU decoding error signals in real time. The experiment demonstrated error correction during computation. [Quantinuum announcement](https://quantinuum.gcs-web.com/news-releases/news-release-details/quantinuum-demonstrates-first-fault-tolerant-quantum-computation) |
| 3 Dec | NIST reaffirmed confidence in its PQC standards, called for faster migration of high-risk systems and announced a review of its deprecation schedule for quantum-vulnerable algorithms. [NIST assessment](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) |
| 3 Dec | Cloudflare brought its company-wide migration target forward from 2029 to **2027**. It reported that **73% of human connections** to its network already used post-quantum encryption, while those connections still used classical certificates for authentication. On the separate leg from Cloudflare to an origin server, it already supported post-quantum authentication with a private CA. [Cloudflare’s Project Quantum Leap](https://blog.cloudflare.com/project-quantum-leap/) |
| 3–4 Dec | Chrome and Edge announced plans to withdraw trust in publicly trusted TLS chains containing a P-256 CA key by **15 March 2027**. A P-384 leaf can still chain through a P-256 intermediate. [Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/) · [Edge announcement](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) |
| 5 Dec | OpenAI and Anthropic said they had independently found mathematical weaknesses while testing unreleased models. They described the findings as separate from the public lattice papers and said NIST’s PQC standards were unaffected. Both labs targeted the **first half of 2027** for their own migrations, with critical systems moving earlier. [Labs’ joint disclosure](https://openai.com/index/joint-statement-recent-advances-cryptography/) |
| 8 Dec | Anthropic announced restrictions on using Claude to develop attacks against widely deployed cryptography. This was a change in model-use policy. [Associated Press reporting](https://apnews.com/article/d5b36b40e9086d99e62387ff016e37dc) |

**What to check now.** Run `pqcheck roots example.com` to inspect the certificate chain and `pqcheck probe example.com` to see which key exchange the endpoint negotiates. pqcheck v0.2.0 applies a broader migration policy than the browser announcements: it also flags P-256 leaf certificates, SSH host keys and plain P-256 key exchange. `pqcheck deps .` identifies libraries with P-384 support for an interim classical migration. [Package versions and provider requirements](#packages-with-post-quantum-and-p-384-support)

## Overview

`pqcheck` looks at SSH, TLS, certificates, databases, Terraform, and AWS or Azure, then says what is post-quantum, what is still classical, and what is old enough to alarm.

It is a read-only checker plus a generator for a private ML-DSA certificate and a hybrid SSH key. It does not install trust anchors and it does not change cloud resources.

Key exchange and certificates are separate. Hybrid ML-KEM on a TLS connection is already possible in many places. An ML-DSA certificate is a different change, and several AWS services still cannot issue or present one.

Capability statements below were checked on 5 December 2026.

## Install

Go 1.27.4 or later (earlier 1.27 releases have a `net/http` vulnerability, GO-2026-6859). The TLS, STARTTLS and SSH probes run in-process with Go's own TLS and a small SSH reader, so they need no `openssl` or `ssh` binary. OpenSSL 3.5 or later is used only as a fallback, for the one thing Go's TLS lacks: pure ML-KEM-768 (`brew install openssl@3`, then `--openssl $(brew --prefix openssl@3)/bin/openssl`). The local `ssh -Q`, `ssh -G` and `sshd -T` checks and `gen` still use the installed OpenSSH and OpenSSL. `cloud aws` uses the AWS SDK for Go and needs no AWS CLI. The Azure CLI is used only by `cloud azure`.

```
go install github.com/jverhoeks/postquantum/cmd/pqcheck@latest
```

Or download a release binary for macOS or Linux (amd64 and arm64) from the [releases page](https://github.com/jverhoeks/postquantum/releases). Check it against `SHA256SUMS`:

```
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf pqcheck-v*-darwin-arm64.tar.gz
```

From this tree:

```
make build          # ./pqcheck, version from git describe
pqcheck version
```

## Commands

```
pqcheck doctor
pqcheck workstation [ssh-dir]
pqcheck server
pqcheck scan [ssh-dir]
pqcheck probe TARGET... [-f FILE|-]
pqcheck ssh [DIR]
pqcheck certs [PATH...]
pqcheck roots [TARGET|FILE...]
pqcheck terraform [PATH|GIT-URL]
pqcheck deps [PATH|GIT-URL]
pqcheck cloud status|azure
pqcheck cloud aws [--region R] [--profile P] [--services s3,elbv2,...]
pqcheck gen ssh [--type mldsa44-ed25519|ed25519|ecdsa-p384|rsa-4096]
pqcheck gen cert [--alg mldsa65|mldsa44|mldsa87|ec-p384|ec-p521|rsa-3072|rsa-4096]
```

`doctor` prints the provider list and the local SSH client. `workstation` adds user keys and local database clients. `server` looks at `sshd`, listeners, certificate directories, and database server settings. `scan` runs both. `cloud status` prints the capability list and does not call a cloud API. `cloud aws` grades the live resources in one region (see [AWS resources in a region](#aws-resources-in-a-region)).

Global flags: `--json`, `--strict`, `--no-save`, `--save-dir DIR`, `--timeout 10s`, `--openssl PATH`, `--bundle FILE`, `--sni NAME`, `--public`, `--private`, `--jobs 8`, `--color auto|always|never`, `--no-color`, `--plain`, `--hide-ok`. `cloud aws` also takes `--region`, `--profile` and `--services`.

### Output

On a terminal, pqcheck starts with a verdict (`ACTION NEEDED`, `REVIEW`, `CLASSICAL CRYPTO IN USE`, or `READY`), the count per level, and a bar showing how many scored items already use post-quantum cryptography. Each score shows its family, a 0 to 100 bar, and one bullet per reason: `✗` broken or old, `!` a deadline or classical crypto, `✓` post-quantum, `•` information. At the end, "Needs attention" lists every fail and warn with its main reason, followed by numbered next steps. While probes run, a progress line is drawn on stderr.

```
pqcheck 0.2.0 · probe · 2026-12-06 10:56 UTC

[✗ ACTION NEEDED]  ✗ 1 fail  ✓ 1 ok
post-quantum ████████████████████ 2/2  pq-hybrid 2

── Probes ────────────────────────────────────────────────────────────
  ✓ OK    a.example                               pq-hybrid ████████░░  85
          ✓ Hybrid post-quantum key exchange X25519MLKEM768.
          ! Also accepts TLS 1.2. TLS 1.2 cannot carry ML-KEM, ...
  ✗ FAIL  ssh://b.example                         pq-hybrid ███░░░░░░░  35
          ✓ Hybrid post-quantum key exchange mlkem768x25519-sha256.
          ✗ Still accepts old cryptography: ssh-rsa.

Needs attention
  ✗ ssh://b.example  Still accepts old cryptography: ssh-rsa.
```

`pqcheck workstation` on a laptop with four demo keys and no ssh-agent:

```
pqcheck 0.1.0-dev · workstation · 2026-12-06 11:53 UTC
~/.ssh

 ✗ ACTION NEEDED   ✗ 1 fail  ◐ 4 watch  ✓ 1 ok  · 2 info
post-quantum ░░░░░░░░░░░░░░░░░░░░ 0/5  elliptic 2 · rsa 2

── SSH client ──────────────────────────────────────────────────────────────────────────────────────
  · INFO  ssh
          OpenSSH_10.6p1, OpenSSL 4.1.0 23 Oct 2026
  ✓ OK    ssh
          This ssh can use the hybrid signature ssh-mldsa44-ed25519.
  ◐ WATCH algorithm order
          Key exchange prefers a post-quantum algorithm (mlkem768x25519-sha256). ssh-mldsa44-ed25519
          is offered after classical host keys, so a server with both keeps the classical key. Put
          the hybrid name first, then the rest of the algorithms this ssh actually supports.

── SSH keys ────────────────────────────────────────────────────────────────────────────────────────
  ✗ FAIL  ~/.ssh/ci_ecdsa.pub  ecdsa-sha2-nistp256 256  SHA256:3nnTi+RtQj5U9R0cNGmxGweIxUHT19wsfBqhYYHlMeM  elliptic  ███░░░░░░░  35
          ✗ ECDSA P-256 signature. P-256 is an error. Use ecdsa-sha2-nistp384 or ssh-mldsa44-ed25519.
  ◐ WATCH ~/.ssh/deploy_rsa.pub  ssh-rsa 2048  SHA256:FNizeRy4tDhXB8WaGt+nk6yfU94R8uyRSEox+EIgaEM  rsa       █████░░░░░  50
          • RSA 2048 SSH key.
  ◐ WATCH ~/.ssh/id_ed25519.pub  ssh-ed25519 256  SHA256:hMsjyroJGczxRNViexhockvCDni63U7evmQf8ee/USk  elliptic  ███████░░░  70
          ! Ed25519 signature. Sound classical key. Quantum-vulnerable. Keep it beside a hybrid key.
  ◐ WATCH ~/.ssh/legacy.pem (private key, no .pub)  PEM rsa 2048  SHA256:k6+C+e2JfstnGpc1N0PdiYTAGAAzE9JXvVwtEAxSvDE  rsa       █████░░░░░  50
          • RSA 2048 SSH key.
          • PEM private key with no .pub beside it, stored without a passphrase. Only its public
            half was read. Contents are not shown.

── SSH agent ───────────────────────────────────────────────────────────────────────────────────────
  · INFO  agent
          No ssh-agent found: SSH_AUTH_SOCK is not set and the ssh config names no IdentityAgent.
          Name one with --agent secretive, --agent 1password or --agent PATH.

── Keys to update ──────────────────────────────────────────────────────────────────────────────────
  › Every SSH key without a post-quantum signature, worst first. ID is the start of the SHA-256
    fingerprint. Replace RSA and old keys; keep Ed25519 beside a new hybrid key: pqcheck gen ssh
  ID          Name        Key           Path
  3nnTi+RtQj  ci_ecdsa    nistp256      ~/.ssh/ci_ecdsa.pub
  FNizeRy4tD  deploy_rsa  rsa 2048      ~/.ssh/deploy_rsa.pub
  k6+C+e2Jfs  legacy.pem  PEM rsa 2048  ~/.ssh/legacy.pem
  hMsjyroJGc  id_ed25519  ed25519       ~/.ssh/id_ed25519.pub

Next steps
   1. List ssh-mldsa44-ed25519 before the classical host key algorithms. Keep Ed25519 in the list so
      older servers still work.
   2. Keep this Ed25519 key for older servers. Add a hybrid key beside it: pqcheck gen ssh --type
      mldsa44-ed25519
```

Results that pass are shown as `✓ OK`. `--hide-ok` (or `--only-issues`) leaves them out of the terminal layout and the plain format, and prints how many it hid under the verdict. The verdict, the counts and the exit code still include them, and the saved JSON keeps every result.

Colours follow `NO_COLOR` and `TERM=dumb`. When stdout is a pipe or a file, pqcheck prints the classic one-line-per-finding format, so scripts and `grep` keep working; `--plain` forces that format on a terminal. `--color=always` forces the terminal layout with colours, for example into `less -R`.

### Probe targets

```
https://host          ssh://host           tls://host:port
smtp://host           smtps://host         imap://host
postgres://host       mysql://host         redis://host
rediss://host         mongodb://host       mssql://host
mqtts://host          host                 host:443
mx://domain
```

`host:22` is rejected. Use `ssh://host`. An IP address is probed without SNI unless you pass `--sni`.

`probe` negotiates the modern handshake, then asks whether the peer still accepts TLS 1.0, TLS 1.1, a TLS 1.2 SHA-1 cipher, or static RSA key exchange (`TLS_RSA_WITH_AES_*_GCM`, `AES256-SHA256`). Static RSA key exchange is an alarm even with an AEAD cipher: it has no forward secrecy, so anyone who records the traffic and later gets the server key can decrypt it all. After a TLS 1.3 handshake it also asks for TLS 1.2. That is not an alarm, but the score says so, because TLS 1.2 cannot carry ML-KEM.

Every try runs in Go, including the old protocols and ciphers Go keeps off by default. Go has no DHE cipher suites, so when Go is refused TLS 1.0 or 1.1, pqcheck asks again with `openssl` if it is installed, and otherwise says in the try's error that DHE was not tried. Pure `MLKEM768` in the group list also goes to `openssl`. When Go cannot finish the main handshake at all, `openssl` takes over the whole probe. The JSON field `engine` says which one did the handshake (`go` or `openssl`).

The score also notes two things that do not lower it. When the key exchange is post-quantum but the certificate key is classical (RSA or ECDSA), it says that authentication is still quantum-vulnerable. That is less urgent, since forging an identity needs a quantum computer during the connection. When a leaf covers more than 25 names, it says how many share the one key. SSH records the server's offered algorithms. An offered `ssh-rsa` host key is an alarm even when the negotiated key is Ed25519.

On TLS 1.3 it also offers each post-quantum group on its own: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768` and `MLKEM1024`. A group counts only when the server picks it. The list appears as a reason line and as `pq_groups` in `--json`. It is information: the family and points still come from the session a normal client negotiates. A server that accepts a PQ group but negotiates a classical one by default gets an action to put the PQ group first.

```
pqcheck probe -f targets.txt                   # one target per line, # comments
cat targets.txt | pqcheck probe -              # the same list from stdin
pqcheck probe --jobs 16 -f targets.txt         # 16 targets at a time
```

Targets run 8 at a time by default (`--jobs 1` to `64`). Output keeps the input order. A list holds at most 1000 targets.

Example, 6 December 2026: `google.com` and `smtp.gmail.com` accept `X25519MLKEM768` and `MLKEM1024`. `cloudflare.com` accepts `X25519MLKEM768` only. `github.com` accepts none and negotiates `X25519`.

### SMTP

```
pqcheck probe smtp://smtp.example.com          # STARTTLS on 587 (submission)
pqcheck probe smtp://mx.example.com:25         # STARTTLS on 25 (MX, server to server)
pqcheck probe smtps://smtp.example.com         # implicit TLS on 465
pqcheck probe mx.example.com:25                # a bare port 25 or 587 is also STARTTLS
```

`smtp://` reads the greeting, sends EHLO and asks for STARTTLS itself, and then scores the TLS session like any other: group, protocol, cipher, certificate chain, and whether the server still accepts TLS 1.0, TLS 1.1, or a SHA-1 cipher after STARTTLS. A server that answers EHLO without STARTTLS is an alarm with the family `old`, because mail on that port stays plaintext. A server that refuses the session (a `554` greeting, or a rejected EHLO) is a warning, not a plaintext alarm, because a refusal says nothing about TLS. The other STARTTLS protocols work the same way. An IMAP server that does not list STARTTLS, a PostgreSQL server that answers `N` to SSLRequest, and a MySQL server without the SSL capability are plaintext alarms. A refused command (`AUTH TLS`, `STLS`, LDAP StartTLS) is a warning. `smtp://` defaults to 587. Mail exchangers listen on 25, so name the port for an MX host.

The EHLO name is `mail.example.com`, the same default as `openssl s_client`, so the machine's own hostname is not sent. Set `PQCHECK_EHLO=name` if a server rejects that. Many home and cloud networks block outbound port 25. A timeout on `:25` usually means the network, not the server. Try 587 or run from a host that is allowed to send mail.

```
pqcheck probe mx://example.com                 # every MX host of the domain, on port 25
```

`mx://domain` looks up the MX records and probes each host as `smtp://host:25`, in preference order, at most 10. A domain with no MX record falls back to the domain itself (the implicit MX of RFC 5321). A null MX (`.`) means the domain takes no mail, and is reported as a note with nothing to probe. The port-25 warning above applies.

`imap://`, `pop3://`, `ldap://`, `ftp://`, `postgres://` and `mysql://` use the same STARTTLS path. `imaps://`, `pop3s://` and `ldaps://` are implicit TLS.

Example, 5 December 2026: `smtp://smtp.gmail.com` negotiates `X25519MLKEM768` on TLS 1.3 (`pq-hybrid`), and is an alarm because port 587 still accepts TLS 1.0 with `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA`.

### SSH

```
pqcheck probe ssh://github.com
pqcheck probe ssh://bastion.example:2222
pqcheck ssh [DIR]                              # your keys and ~/.ssh/config
pqcheck server                                 # includes sshd -T and /etc/ssh host keys
pqcheck gen ssh                                # a new ssh-mldsa44-ed25519 key
```

`ssh://host` connects, sends its own version line, and reads the server's version and its key exchange offer (KEXINIT), which every SSH server sends before authentication. Then it closes the connection. Nothing from your `~/.ssh/config` or agent is used, and no key is sent. The negotiated key exchange, host key algorithm and cipher are what a current OpenSSH client would pick from that offer, whatever `ssh` is installed locally. The host key is not compared with `known_hosts`. This is a scan, not a trust decision.

The score uses the negotiated key exchange. `mlkem768x25519-sha256` and `sntrup761x25519-sha512` are `pq-hybrid`. `curve25519-sha256` is `elliptic`. `diffie-hellman-group1-sha1` and `group14-sha1` are `old`. The probe also lists every algorithm the server offers. If it still offers `ssh-rsa` (SHA-1 signatures), SHA-1 key exchange, or CBC ciphers, the result is an alarm, even when the session itself negotiated something modern. A client that can be downgraded is not protected.

`pqcheck ssh` grades each key in `~/.ssh` (or `DIR`) and the client's `KexAlgorithms`. It reads every `*.pub`, `authorized_keys` and `authorized_keys2`, plus private keys that have no `.pub` beside them. Each key is reported by file (and line, for `authorized_keys`), type, size and SHA-256 fingerprint, then the verdict:

```
watch ~/.ssh/id_ed25519.pub  ssh-ed25519 256  SHA256:...  elliptic 70 mixed
watch ~/.ssh/authorized_keys:4  ssh-rsa 3072  SHA256:...  rsa 55 mixed
watch ~/.ssh/svc.pub  PEM rsa 2048  SHA256:...  rsa 50 mixed
```

Keys are parsed in Go, not with `ssh-keygen`. Only the file and line, key type, size and fingerprint are printed. The key comment is kept in the JSON run file only. A line that is not a public key is counted ("2 line(s) are not OpenSSH public keys"), never echoed. A PEM `PUBLIC KEY` (for example a key-pair login to a database service) is graded and marked as not usable by ssh. A file named `.pub` that holds a private key is a `warn`, and its contents are not shown. For an OpenSSH private key with no `.pub`, only the public half in its unencrypted header is read, so no passphrase is needed. `authorized_keys` lines with options such as `from=` or `command=` are read too. Ed25519 is `elliptic` and not an alarm. ECDSA P-256, RSA below 2048, DSA, and the OpenSSH 10.4 experimental name `ssh-mldsa44-ed25519@openssh.com` are alarms. P-384 is the interim classical host key. `pqcheck server` reads `sshd -T` when it can, or `/etc/ssh/sshd_config`, and grades the host keys.

Example, 5 December 2026: `ssh://github.com` negotiates `mlkem768x25519-sha256` with an Ed25519 host key, and is an alarm because GitHub still offers `ssh-rsa`.

### Dependencies

`pqcheck deps [PATH]` walks a directory for lockfiles and grades the crypto libraries and runtimes pinned in them. It reads files only: nothing is installed or resolved.

| Ecosystem | Files read |
|---|---|
| Go | `go.mod`: the `go` line, `require` lines, and `godebug` lines such as `tlsmlkem=0` or `default=go1.23` that turn PQ key exchange off |
| Node.js | `package-lock.json` (v1, v2, v3), `npm-shrinkwrap.json`, `package.json` `engines.node`, `.nvmrc`, `.node-version` |
| Python | `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, pinned `name==version` lines in `requirements*.txt` |
| Rust | `Cargo.lock` |
| Java | `gradle.lockfile`, `pom.xml` (literal and `${property}` versions; a version from a parent POM or BOM is not seen), `build.gradle`, `build.gradle.kts`, `gradle/libs.versions.toml`, and the JDK from `.java-version`, `.sdkmanrc`, the Gradle toolchain or `maven.compiler.release` |
| .NET | `packages.lock.json`, `PackageReference` in `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `Directory.Build.props`, the `TargetFramework`, and `global.json` |
| PHP | `composer.lock` (and its `platform.php`), `composer.json` `require.php` or `config.platform.php` |

`node_modules`, `vendor`, `.venv`, `venv`, `target`, `.git`, `__pycache__`, `.tox` and `~/Library` are skipped. Ctrl-C stops the walk.

Each library in the support table gets one of:

- `ok`: this version supports post-quantum algorithms, with what later versions add.
- `watch`: upgrade to the version shown, or replace a pre-standard Kyber or Dilithium library. A library that depends on another is checked against it too: paramiko 5.1 needs cryptography 48, and rustls only has PQ with the aws-lc-rs provider, not ring.
- `info`: support depends on a backend (liboqs, the system OpenSSL), the library has no PQ support but is often pulled in by another package (ring, PyNaCl, node-forge), or the name is not the library people expect (`oqs` on PyPI is not Open Quantum Safe).
- `warn`: a version below a security floor. Today this is only liboqs-python before 0.16.0.2 (GHSA-w696-4vrr-x6x3).

The first version that counts as post-quantum ready, checked on 8 December 2026:

| Ecosystem | PQ ready from | No PQ (move off, or ignore if transitive) |
|---|---|---|
| Go | toolchain `go 1.24` (X25519MLKEM768 by default; 1.26 adds the SecP hybrids, 1.27 `crypto/mldsa`), x/crypto v0.38.0 (SSH mlkem768x25519), circl v1.5.0 | liboqs-go depends on the linked liboqs |
| Python | cryptography 48.0.0, paramiko 5.1.0 and asyncssh 2.24.0 (both with cryptography 48), pycryptodome 4.2.0, liboqs-python 0.16.0.2 (a security floor), pqcrypto 0.3.0, kyber-py 1.0.1, dilithium-py 1.0.0 | PyNaCl, pycryptodomex (frozen 3.x line); pyOpenSSL follows the OpenSSL in cryptography |
| Node.js | Node 24.7.0 (22.20.0 for hybrid TLS only), @noble/post-quantum 0.2.0, mlkem 2.3.0, jose 6.1.0 | crystals-kyber (replace), node-forge, ssh2 |
| Rust | rustls 0.23.27 with aws-lc-rs, aws-lc-rs 1.12.0, rustls-post-quantum 0.2.0, russh 0.54.6, ml-kem 0.2.0, ml-dsa 0.1.0, slh-dsa 0.1.0, pqcrypto 0.18.0, oqs 0.10.0, libcrux-ml-kem, libcrux-ml-dsa; the openssl crate follows the system OpenSSL | ring, pqcrypto-kyber and pqcrypto-dilithium (replace) |
| Java | JDK 27 or 25.0.5 (hybrid TLS by default; 24, 26, 21.0.13 and 17.0.21 have the ML-KEM and ML-DSA APIs only), bcprov-jdk18on 1.79, bcpkix-jdk18on 1.79, bctls-jdk18on 1.81, sshd-core 2.15.0, mwiede jsch 0.2.22, Corretto Crypto Provider 2.5.0 (ML-DSA), conscrypt 2.6.0, tink 1.21.0 | bcprov-jdk15on and bcpkix-jdk15on (frozen at 1.70) |
| .NET | `net10.0` (MLKem, MLDsa, SlhDsa; needs OpenSSL 3.5+ or a Windows build with PQC), BouncyCastle.Cryptography 2.5.0 (2.7.0 for TLS), SSH.NET 2025.0.0, Microsoft.Bcl.Cryptography 10.0.0 (Windows only below net10.0) | Portable.BouncyCastle, BouncyCastle, BouncyCastle.NetCore, Renci.SshNet |
| PHP | paragonie/sodium_compat 2.6.0 or 1.25.0, paragonie/pqcrypto_compat 0.1.0, web-token/jwt-framework 4.3.0 (needs PHP 8.4+ and OpenSSL 3.5+) | phpseclib, firebase/php-jwt, lcobucci/jwt |

PHP has no PQ API of its own, and .NET's PQ classes and TLS depend on the OS, so for both the runtime row is `info` or a version floor, not a promise. A Java version in `pom.xml` or a Gradle toolchain is the compile target, not the JDK that runs the code, so only a pinned JDK (`.java-version`, `.sdkmanrc`) is graded. Every row in `internal/deps/rules.go` has a source link (a changelog or release list where there is one, otherwise the registry page). A library not in the table is not graded.

### Packages with post-quantum and P-384 support

P-384 (secp384r1) is a classical curve. If a protocol requires **P-384 and ML-KEM in the same key exchange**, check the named group. A P-384 certificate or SSH host key identifies a signer and can accompany a different key exchange.

| Package or runtime | Version | P-384 hybrid available |
|---|---|---|
| Go `crypto/tls` | 1.26 | TLS `SecP384r1MLKEM1024` enabled by default. [Go release notes](https://go.dev/doc/go1.26) |
| OpenSSL | 3.5.0 | TLS `SecP384r1MLKEM1024`. Rust’s `openssl` crate and Python’s `pyOpenSSL` inherit group support from the OpenSSL library loaded at runtime. [OpenSSL supported groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) |
| Java `org.bouncycastle:bctls-jdk18on` | 1.86 for inclusion in the default groups | TLS `SecP384r1MLKEM1024`. [BC Java release notes](https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md) |
| Java `org.apache.sshd:sshd-core` | 2.15.0 | SSH `mlkem1024nistp384-sha384`, with Bouncy Castle on the classpath. [Apache MINA SSHD release notes](https://github.com/apache/mina-sshd/blob/master/docs/changes/2.15.0.md) |
| npm `@noble/post-quantum` | 0.5.0 | P-384 + ML-KEM hybrid primitive for application code. [noble releases](https://github.com/paulmillr/noble-post-quantum/releases) |

For applications that need **both capabilities in one stack**, the following are feature floors for the operation shown. Use a maintained patch release. For TLS and SSH, peers must also agree on a group.

| Package | Minimum for the listed PQ capability | Role of P-384 |
|---|---|---|
| Go `golang.org/x/crypto/ssh` | v0.38.0 with Go 1.24 for ML-KEM/X25519 | SSH host key |
| Python `cryptography` | 47.0.0 with AWS-LC or BoringSSL, or 48.0.0 with OpenSSL 3.5+ for ML-KEM and ML-DSA | ECDH and ECDSA via `SECP384R1` |
| Python `asyncssh` | 2.18.0 with liboqs for ML-KEM exchange, or 2.24.0 with `cryptography` 48+ | SSH host key |
| Python `paramiko` | 5.1.0 with ML-KEM-capable `cryptography` 48+ | SSH host key |
| Python `pycryptodome` | 4.1.0 for ML-DSA, 4.2.0 for ML-KEM | ECC keys |
| npm `jose` | 6.1.0 for ML-DSA identifiers, with a runtime supporting ML-DSA via Web Crypto | ES384 signatures |
| Rust `rustls` | 0.23.22 with the aws-lc-rs provider for hybrid TLS, 0.23.27 for default preference | Classical TLS group |
| Rust `aws-lc-rs` | 1.12.0 for stable ML-KEM, 1.18.0 for stable ML-DSA | ECDH and ECDSA |
| Java `bcprov-jdk18on` or `bcprov-jdk15to18` | 1.79 for standardized ML-KEM, ML-DSA and SLH-DSA | ECDH and ECDSA |
| Java `com.github.mwiede:jsch` | 0.2.22 for ML-KEM SSH exchange with a suitable provider, 0.2.25 for JDK 24’s built-in ML-KEM | SSH host key |
| Java `AmazonCorrettoCryptoProvider` | 2.5.0 for ML-DSA | ECDH and ECDSA |
| Java `conscrypt-openjdk-uber` | 2.6.0 for ML-KEM/X25519 TLS | Classical TLS group |
| Java `com.google.crypto.tink:tink` | 1.21.0 for ML-DSA | ECDSA P-384 with SHA-384 |
| NuGet `BouncyCastle.Cryptography` | 2.5.0 for standardized PQ primitives, 2.7.0 for ML-KEM/X25519 TLS | ECDH and ECDSA |
| NuGet `SSH.NET` | 2025.0.0 for ML-KEM/X25519 SSH exchange | SSH host key |

The [package rules and upstream changelogs](internal/deps/rules.go) document the version and provider requirements used by `pqcheck deps`.

A lockfile entry is not proof that the code uses the library. Only a `warn` changes the exit code, and only with `--strict`. "Dependencies to update" at the end lists every `watch` and `warn` with the version to move to.

### Git repositories

`deps` and `terraform` also take a git URL instead of a directory: `https://`, `ssh://`, `git://` or `git@host:owner/repo`, with an optional `#branch` or `#tag`.

```
pqcheck deps https://github.com/rustls/rustls
pqcheck deps git@github.com:example/service.git#release-2.4
pqcheck terraform https://github.com/example/infra#main
```

pqcheck runs the `git` binary, so your ssh keys and credential helpers work for private repositories. It makes a shallow clone of one branch with no blobs, then checks out only the files the command reads (lockfiles, or `*.tf`). The clone goes to a temporary directory that is deleted after the run, and the report names the commit it read. Hooks are off, symlinks are checked out as plain files, only the https, ssh and git transports are allowed, and git never prompts. A URL with a token in it is shown as `https://[redacted]@host/...`. A clone stops after 10 minutes.

## Scores

Each service with a certificate or an encrypted session gets one family:

| Family | Meaning |
| --- | --- |
| pq-hybrid | A post-quantum algorithm paired with a classical one: `X25519MLKEM768`, `SecP256r1MLKEM768`, `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, an `ssh-mldsa44-ed25519` key, a certificate with a composite ML-DSA signature, or a PQ load balancer policy |
| pq-pure | Post-quantum with no classical half: ML-KEM-1024 on its own (CNSA 2.0 policies), a certificate with an ML-DSA or SLH-DSA key, or an ML-DSA or ML-KEM KMS key |
| elliptic | X25519, P-384, P-521, Ed25519. P-256 is the same family and is an alarm |
| rsa | RSA signatures or key exchange |
| old | SSL, TLS before 1.2, SHA-1, DSA, CBC, 3DES, RC4, SSH `ssh-rsa`, DH group1 |

Points run from 0 to 100. 80 and above is good. 36 to 79 is mixed. An alarm is capped at 35, with one exception: a live service whose only alarm is that it still accepts old protocols or ciphers loses 25 points, to at most 60. It is still an alarm and still fails, but a post-quantum server that can be downgraded scores above a classical one. The family stays the family of the negotiated session, so a hybrid handshake that still accepts TLS 1.0 is `pq-hybrid`, an alarm, and 60 points.

Each live TLS or SSH service also shows three parts, so you can see what is already done and what is left:

```
  ✗ FAIL  www.example.com                       pq-hybrid ██████░░░░  60
          key exchange ✓ X25519MLKEM768, TLS 1.3
          certificate  ! ECDSA P-384
          old crypto   ✗ accepts TLSv1.0, AES128-SHA (RSA key exchange)
```

`key exchange` is ✓ when it is post-quantum. `certificate` (or `host key` for SSH) is ✓ for an ML-DSA or SLH-DSA key, ! for a classical one that still works, and ✗ when it is broken. `old crypto` is ✓ when no old protocol or cipher was accepted, ! when only TLS 1.2 is left, and ✗ when the server can be downgraded. The JSON has the same in `parts`, each with `name`, `state` (`pq`, `ok`, `classical`, `broken`) and `detail`.

Hybrid key exchange scores 85 and pure ML-KEM key exchange scores 75. A hybrid stays safe if either half holds, which is why it is the default for TLS and SSH. Pure post-quantum is what CNSA 2.0 asks for, and it is the normal shape for signatures: an ML-DSA certificate or KMS key scores 90. The summary line counts the two families separately, for example `pq-hybrid 3  pq-pure 1`.

A certificate's family follows its own key. An EC leaf signed by an ML-DSA CA is `elliptic`: the issuer's signature is post-quantum, but the leaf key is still quantum-vulnerable, and the reason line says so. An ML-DSA leaf under an EC CA is `pq-pure`, with a note about the classical issuer. `pq-hybrid` is kept for composite signature names that carry both halves.

Plain RSA, P-384, P-521, X25519, and Ed25519 are not alarms by themselves. ECDSA P-256 is an alarm on a leaf, a CA, a key exchange, an SSH host key, and a key algorithm, including a private CA and a certificate that expires before 15 March 2027. A public chain that still has a P-256 CA key on that date is also what Chrome will reject. P-384 is the interim classical curve. A hybrid such as `SecP256r1MLKEM768` stays `pq-hybrid`: ML-KEM still protects recorded traffic, and the P-256 half is the curve to retire. The tool refuses to create a new P-256 CA or key.

## What is saved

Every command writes `pqcheck-data/<UTC time>-<command>.json` and appends `pqcheck-data/index.jsonl`. Override the directory with `--save-dir` or `PQCHECK_SAVE_DIR`. `--no-save` skips the file. `--json` prints the document on stdout and the path on stderr.

The file keeps public certificate PEM, subject alternative names, validity, days remaining, the chain, fingerprints, the negotiated protocol, group, and cipher, what old cryptography was still accepted, scores, and actions. It refuses to save a document that contains a private key. Passphrases and URL userinfo are redacted. The directory is created with mode `0700` and each file with mode `0600`.

## AWS certificates, checked 5 December 2026

These can create an ML-DSA certificate or signature now. You opt in by creating the new key or CA:

- AWS Private CA: ML-DSA-44, ML-DSA-65, and ML-DSA-87 authorities, certificates, CRLs, and OCSP.
- AWS KMS: `ML_DSA_44`, `ML_DSA_65`, and `ML_DSA_87` for Sign and Verify. ML-KEM Encapsulate is separate and is missing in UAE, Bahrain, and China.
- IAM Roles Anywhere: ML-DSA trust anchors and end-entity certificates.
- AWS CloudHSM: ML-DSA keys. Client SDK 5.18 or later can build a CSR and a certificate.

These still cannot issue or present an ML-DSA certificate:

- ACM public certificates, and ACM import. RSA and ECDSA only. The November 2026 Essentials and Pro plans are an inventory. They do not add a key algorithm.
- Application Load Balancer and Network Load Balancer. A PQ security policy turns on hybrid ML-KEM. The listener certificate stays RSA or ECDSA.
- API Gateway. A REST custom domain can opt into a PQ policy for key exchange. The certificate is ACM, so it is not ML-DSA. The hop to the backend is TLS 1.2 with no post-quantum key exchange.
- CloudFront. Viewer key exchange is already hybrid on every policy. The viewer certificate is public ACM. The origin hop is not post-quantum yet.
- Classic Load Balancer. No post-quantum plan and no TLS 1.3.
- Public web PKI. No browser-trusted public CA issues an ML-DSA certificate. Chrome's public-web plan is Merkle Tree Certificates. A private CA can use ML-DSA now.

Key exchange, which is not a certificate:

- CloudFront viewer is already on. CloudFront origin is listed as coming soon.
- ALB and NLB listeners are opt-in. Use `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` or the FIPS variant. CNSA 2.0 policies use pure ML-KEM-1024 plus a classical fallback. The console default for a new listener is the 2025-09 PQ policy. The AWS CLI, CloudFormation, CDK, and Terraform default a blank policy to `ELBSecurityPolicy-2016-08`.
- Aurora MySQL 8.4.8 and later, Aurora and RDS for PostgreSQL 18, and DocumentDB 8.0.3 can opt into hybrid key exchange. The database certificate stays classical.
- Site-to-Site VPN can add an ML-KEM additional key exchange on IKEv2 tunnels. That is not a certificate.
- Most service endpoints negotiate hybrid ML-KEM when the client offers it. DynamoDB Accelerator, DynamoDB FIPS, and S3 Multi-Region Access Points are not there yet.

`pqcheck cloud status` prints this list. `pqcheck terraform` scores `.tf` files and adds a separate "Not available yet" section for the platform gaps. A gap does not turn a correctly set PQ listener policy into an alarm.

## AWS resources in a region

`pqcheck cloud aws` reads the live resources in one region with the AWS SDK for Go and grades each one. No AWS CLI is needed. It only calls `List`, `Describe` and `Get` operations. Credentials come from the usual places: environment variables, `~/.aws/config` and `~/.aws/credentials`, SSO (`aws sso login`), and instance or container roles. A role that needs MFA asks for the code on the terminal. The region is `--region`, else `AWS_REGION`, else `AWS_DEFAULT_REGION`, else the region in `~/.aws/config` for `--profile` (or `AWS_PROFILE`). Every list call follows all pages.

```
pqcheck cloud aws --region eu-west-1
pqcheck cloud aws --region us-east-1 --profile audit --services s3,alb,kms
pqcheck cloud aws --region eu-west-1 --hide-ok --json
```

| `--services` name | What is read | How it is graded |
|---|---|---|
| `elbv2` (`alb`, `nlb`) | HTTPS and TLS listeners | `SslPolicy`: a PQ policy is pq-hybrid, a CNSA 2.0 policy is pq-pure, `ELBSecurityPolicy-2016-08` and older are alarms |
| `elb` (`classic`) | HTTPS and SSL listeners | Always an alarm: no TLS 1.3 and no PQ policy |
| `acm` | Issued certificates | Key algorithm. ACM issues RSA and ECDSA only |
| `acm-pca` | Private CAs | `ML_DSA_*` is pq-pure. Anything else gets a "create a new ML-DSA CA" action |
| `kms` | Asymmetric customer keys | `ML_DSA_*` and `ML_KEM_*` are post-quantum. Symmetric, HMAC and AWS managed keys are counted, not graded |
| `s3` | Buckets in the region and their bucket policy | The endpoint does hybrid ML-KEM for clients that offer it. A bucket whose policy does not deny `aws:SecureTransport = false` is graded down |
| `cloudfront` | Distributions (global) | Viewer minimum protocol. The default `*.cloudfront.net` certificate means TLS 1.0. An `http-only` origin is graded down |
| `apigateway` | REST custom domains and REST APIs, HTTP and WebSocket domains | A security policy with `PQ` in the name is pq-hybrid. `TLS_1_0`, the default, is an alarm. HTTP and WebSocket APIs have no PQ policy |
| `rds` (`aurora`, `docdb`) | DB clusters and standalone instances | PostgreSQL 18 needs `ssl_groups` with `X25519MLKEM768`. Aurora MySQL 8.4.8, DocumentDB 8.0.3, RDS MySQL 8.4.11 and MariaDB 12.3.3 or later negotiate it themselves. Older versions get an upgrade action |
| `vpn` | Site-to-Site VPN tunnels | ML-KEM (methods 35, 36, 37) in the phase 1 and phase 2 additional key exchanges of every tunnel. `optional` and IKEv1 are graded down |
| `transfer` (`sftp`) | Transfer Family servers | The SSH key exchanges in the security policy. `TransferSecurityPolicy-2025-03` is pq-hybrid. `2018-11`, the CloudFormation default, is an alarm |
| `opensearch` | Domains | `EnforceHTTPS` off or a TLS 1.0 policy is an alarm. A policy with `PQ` in the name is pq-hybrid |

A service the credentials cannot read becomes one note ("access denied") and the run continues. Each service stops at 100 resources and says so, and has three minutes before it gives up. Resource names and ARNs are printed in the report and saved in `pqcheck-data/`.

## Azure, same date

Front Door Standard already includes `X25519MLKEM768` and `SecP256r1MLKEM768`. That does not cover the origin hop and it is not an ML-DSA certificate. App Service and Functions have started offering `X25519MLKEM768`, with no switch to require it. Key Vault and Managed HSM have no ML-DSA or ML-KEM key type, so a post-quantum certificate cannot be created there yet. Application Gateway policy `AppGwSslPolicy20220101` is classical TLS 1.2 and 1.3. The 2015 and 2017 policies are old.

## Create a key or a certificate

```
pqcheck gen ssh --type mldsa44-ed25519 --out ./keys --no-passphrase
pqcheck gen cert --alg mldsa65 --ca --cn pq.example --san pq.example --out ./keys --no-passphrase
```

The default SSH type is `mldsa44-ed25519` (OpenSSH 10.6, file `id_mldsa44_ed25519`). Keep an Ed25519 key beside it. GitHub and older servers do not take the hybrid signature yet. The tool prints `KexAlgorithms` and `HostKeyAlgorithms` from this machine's `ssh -Q`, with the post-quantum names first, so an unknown name is not written into `sshd_config`.

The default certificate algorithm is ML-DSA-65. CNSA 2.0 names ML-DSA-87. A leaf lasts 397 days and a CA lasts 3650 unless `--days` is set. Pass `--no-passphrase`, `--passphrase`, or set `PQCHECK_PASSPHRASE`. The private key is mode `0600`. `options.json` does not contain the passphrase.

An encrypted key is encrypted in memory by `openssl pkey` before it reaches the disk. The passphrase goes to OpenSSL through an environment variable, never the command line. `--force` deletes the old key file and creates a new one, so an old file mode is not kept. `--name` is reduced to letters, digits, `.`, `_` and `-`, so it cannot leave `--out`. Signing with `--ca-cert` and `--ca-key` works with an encrypted CA key, also with LibreSSL for an EC or RSA CA. A CA key made by `openssl genpkey -algorithm ML-DSA-65` loads too: OpenSSL writes the seed and the expanded key, and pqcheck keeps the seed. OpenSSL 3.5 or later is needed for ML-DSA.

Private PKI can use these certificates now. Do not install the CA into a public trust store. Public web servers still need a certificate a browser already trusts.

## Network behaviour

`probe` first verifies the chain the server sent. Only when that fails does it follow the AIA URLs, so a server that sends its full chain causes no fetches. When the chain verifies only with an intermediate the server did not send, whether `probe` fetched it or the macOS verifier did, `probe` gives a warning that names the intermediate: browsers fill the gap, but curl, Java, Go and other clients do not. To fill the gap, `probe` follows the certificate's AIA "CA Issuers" URL, up to 6 fetches with 8 seconds each and 3 redirects, over http or https only, with no proxy. It refuses loopback, link-local (including the 169.254.169.254 metadata address), multicast, and unspecified addresses. Private ranges (10/8, 172.16/12, 192.168/16, fc00::/7, and 100.64/10) are refused unless `PQCHECK_AIA_PRIVATE=1` is set, which is for an internal CA whose AIA host is on the private network.

A chain that verifies only against `--bundle` is treated as private PKI, never as public web, so the Chrome public CA rules do not apply to it. `--timeout` applies to each connection. There is no deadline for the whole run, so a long target list is not cut off. Ctrl-C stops the run.

## Exit codes

`0` when nothing failed. A watch, including ordinary elliptic or RSA, stays `0`. `1` when a finding is `fail`. `--strict` also exits `1` on `warn`, including the platform gaps in `cloud status`. Usage and tool errors exit `2`.

## Development

```
make check          # gofmt, go vet, staticcheck, go test -race
make vuln           # govulncheck
make cover          # coverage summary
make fuzz           # every fuzz target, FUZZTIME=10s each
make e2e            # TLS and SMTP probes against servers on 127.0.0.1
make dist           # static binaries and SHA256SUMS in dist/
```

`staticcheck` and `govulncheck` run through `go run` at pinned versions, so nothing needs installing. The end-to-end tests make a throwaway certificate and run Go TLS, STARTTLS and SSH servers on 127.0.0.1, so they need no network and no `openssl`. Only the openssl fallback test needs OpenSSL 3.5 or later: set `PQCHECK_OPENSSL=/opt/homebrew/bin/openssl` (or similar). It skips without it, unless `PQCHECK_REQUIRE_PQ=1`, which turns the skip into a failure. CI runs it on macOS with Homebrew OpenSSL.

Fuzz targets cover target parsing, `s_client` output, the SSH version line and KEXINIT, SMTP, IMAP, LDAP, MySQL and TDS replies, PEM and key files, ML-DSA seeds, and Terraform. A crash input found by the fuzzer is kept under `testdata/fuzz` as a regression test.

Push a tag such as `v0.2.0` to publish a release. The `release` workflow runs the checks, builds the four binaries with `make dist`, and attaches them with `SHA256SUMS`.

## Layout

`cmd/pqcheck` is the CLI. `internal/score` is the rubric. `internal/ready` is the dated provider list. `internal/probe` speaks TLS, STARTTLS, SSH, Redis, and SQL Server. `internal/tf` reads Terraform. `internal/gitsrc` fetches a git URL for `deps` and `terraform`. `internal/deps` reads lockfiles and holds the library support table. `internal/gen` writes keys and certificates. `internal/cloud` reads AWS with the AWS SDK for Go v2, the only third-party module.

## License

Apache License 2.0. See [LICENSE](LICENSE).
