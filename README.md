# pqcheck

`pqcheck` looks at SSH, TLS, certificates, databases, Terraform, and AWS or Azure, then says what is post-quantum, what is still classical, and what is old enough to alarm.

It is a read-only checker plus a generator for a private ML-DSA certificate and a hybrid SSH key. It does not install trust anchors and it does not change cloud resources.

Key exchange and certificates are separate. Hybrid ML-KEM on a TLS connection is already possible in many places. An ML-DSA certificate is a different change, and several AWS services still cannot issue or present one.

Capability statements below were checked on 5 December 2026.

## Install

Go 1.27 or later. OpenSSH and OpenSSL are used when a check needs them. The legacy TLS 1.0, 1.1 and SHA-1 checks work with the LibreSSL `openssl` that ships with macOS. Listing which ML-KEM groups a server accepts needs OpenSSL 3.5 or later (`brew install openssl@3`, then `--openssl $(brew --prefix openssl@3)/bin/openssl`). The AWS CLI and Azure CLI are used only by `cloud aws` and `cloud azure`.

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
pqcheck terraform [PATH]
pqcheck deps [PATH]
pqcheck cloud status|aws|azure
pqcheck gen ssh [--type mldsa44-ed25519|ed25519|ecdsa-p384|rsa-4096]
pqcheck gen cert [--alg mldsa65|mldsa44|mldsa87|ec-p384|ec-p521|rsa-3072|rsa-4096]
```

`doctor` prints the provider list and the local SSH client. `workstation` adds user keys and local database clients. `server` looks at `sshd`, listeners, certificate directories, and database server settings. `scan` runs both. `cloud status` prints the capability list and does not call a cloud API.

Global flags: `--json`, `--strict`, `--no-save`, `--save-dir DIR`, `--timeout 10s`, `--openssl PATH`, `--bundle FILE`, `--sni NAME`, `--public`, `--private`, `--jobs 8`, `--color auto|always|never`, `--no-color`, `--plain`.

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

`smtp://` first reads the greeting and sends EHLO itself, then lets OpenSSL ask for STARTTLS, and then scores the TLS session like any other: group, protocol, cipher, certificate chain, and whether the server still accepts TLS 1.0, TLS 1.1, or a SHA-1 cipher after STARTTLS. A server that answers EHLO without STARTTLS is an alarm with the family `old`, because mail on that port stays plaintext. A server that refuses the session (a `554` greeting, or a rejected EHLO) is a warning, not a plaintext alarm, because OpenSSL prints the same "didn't find STARTTLS" for both. For the other STARTTLS protocols an unclear refusal is also a warning, with the `openssl s_client` command to check by hand. `smtp://` defaults to 587. Mail exchangers listen on 25, so name the port for an MX host.

The EHLO name is OpenSSL's default `mail.example.com`, so the machine's own hostname is not sent. Set `PQCHECK_EHLO=name` if a server rejects that (this needs OpenSSL; LibreSSL's `s_client` has no `-name`). Many home and cloud networks block outbound port 25. A timeout on `:25` usually means the network, not the server. Try 587 or run from a host that is allowed to send mail.

```
pqcheck probe mx://example.com                 # every MX host of the domain, on port 25
```

`mx://domain` looks up the MX records and probes each host as `smtp://host:25`, in preference order, at most 10. A domain with no MX record falls back to the domain itself (the implicit MX of RFC 5321). A null MX (`.`) means the domain takes no mail, and is reported as a note with nothing to probe. The port-25 warning above applies.

`imap://`, `pop3://`, `ldap://`, `ftp://`, `postgres://` and `mysql://` use the same STARTTLS path. `imaps://`, `pop3s://` and `ldaps://` are implicit TLS.

Example, 5 December 2026: `smtp://smtp.gmail.com` negotiates `X25519MLKEM768` on TLS 1.3 (`pq-hybrid`), and is an alarm because port 587 still accepts TLS 1.0 with `ECDHE-ECDSA-AES128-SHA`.

### SSH

```
pqcheck probe ssh://github.com
pqcheck probe ssh://bastion.example:2222
pqcheck ssh [DIR]                              # your keys and ~/.ssh/config
pqcheck server                                 # includes sshd -T and /etc/ssh host keys
pqcheck gen ssh                                # a new ssh-mldsa44-ed25519 key
```

`ssh://host` runs the local `ssh -vv` far enough to read the server's key exchange offer and the negotiated algorithms, then stops before authentication. It passes `-F none`, so nothing from your `~/.ssh/config` is used: no `ProxyCommand`, no agent or X11 forwarding, no port forwards. It logs in as `pqcheck` with batch mode, so no password prompt appears. The host key is not compared with `known_hosts`. This is a scan, not a trust decision.

The score uses the negotiated key exchange. `mlkem768x25519-sha256` and `sntrup761x25519-sha512` are `pq-hybrid`. `curve25519-sha256` is `elliptic`. `diffie-hellman-group1-sha1` and `group14-sha1` are `old`. The probe also lists every algorithm the server offers. If it still offers `ssh-rsa` (SHA-1 signatures), SHA-1 key exchange, or CBC ciphers, the result is an alarm, even when the session itself negotiated something modern. A client that can be downgraded is not protected.

`pqcheck ssh` grades each key in `~/.ssh` (or `DIR`) and the client's `KexAlgorithms`. It reads every `*.pub`, `authorized_keys` and `authorized_keys2`, plus private keys that have no `.pub` beside them. Each key is reported by file (and line, for `authorized_keys`), type, size and SHA-256 fingerprint, then the verdict:

```
watch ~/.ssh/id_ed25519.pub  ssh-ed25519 256  SHA256:...  elliptic 70 mixed
watch ~/.ssh/authorized_keys:4  ssh-rsa 3072  SHA256:...  rsa 55 mixed
watch ~/.ssh/svc.pub  PEM rsa 2048  SHA256:...  rsa 50 mixed
```

Keys are parsed in Go, not with `ssh-keygen`. Only the file and line, key type, size and fingerprint are printed. The key comment is kept in the JSON run file only. A line that is not a public key is counted ("2 line(s) are not OpenSSH public keys"), never echoed. A PEM `PUBLIC KEY` (for example a key-pair login to a database service) is graded and marked as not usable by ssh. A file named `.pub` that holds a private key is a `warn`, and its contents are not shown. For an OpenSSH private key with no `.pub`, only the public half in its unencrypted header is read, so no passphrase is needed. `authorized_keys` lines with options such as `from=` or `command=` are read too. Ed25519 is `elliptic` and not an alarm. RSA below 2048, DSA, and the OpenSSH 10.4 experimental name `ssh-mldsa44-ed25519@openssh.com` are alarms. `pqcheck server` reads `sshd -T` when it can, or `/etc/ssh/sshd_config`, and grades the host keys.

Example, 5 December 2026: `ssh://github.com` negotiates `mlkem768x25519-sha256` with an Ed25519 host key, and is an alarm because GitHub still offers `ssh-rsa`.

### Dependencies

`pqcheck deps [PATH]` walks a directory for lockfiles and grades the crypto libraries and runtimes pinned in them. It reads files only: nothing is installed, resolved or fetched.

| Ecosystem | Files read |
|---|---|
| Go | `go.mod`: the `go` line, `require` lines, and `godebug` lines such as `tlsmlkem=0` or `default=go1.23` that turn PQ key exchange off |
| Node.js | `package-lock.json` (v1, v2, v3), `npm-shrinkwrap.json`, `package.json` `engines.node`, `.nvmrc`, `.node-version` |
| Python | `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, pinned `name==version` lines in `requirements*.txt` |
| Rust | `Cargo.lock` |

`node_modules`, `vendor`, `.venv`, `venv`, `target`, `.git`, `__pycache__`, `.tox` and `~/Library` are skipped. Ctrl-C stops the walk.

Each library in the support table gets one of:

- `ok`: this version supports post-quantum algorithms, with what later versions add.
- `watch`: upgrade to the version shown, or replace a pre-standard Kyber or Dilithium library. A library that depends on another is checked against it too: paramiko 5.1 needs cryptography 48, and rustls only has PQ with the aws-lc-rs provider, not ring.
- `info`: support depends on a backend (liboqs, the system OpenSSL), the library has no PQ support but is often pulled in by another package (ring, PyNaCl, node-forge), or the name is not the library people expect (`oqs` on PyPI is not Open Quantum Safe).
- `warn`: a version below a security floor. Today this is only liboqs-python before 0.16.0.2 (GHSA-w696-4vrr-x6x3).

The table covers Go (the toolchain, x/crypto, circl, liboqs-go), Python (cryptography, pyOpenSSL, liboqs-python, pqcrypto, kyber-py, dilithium-py, asyncssh, paramiko, pycryptodome, pycryptodomex, PyNaCl), npm (Node.js, @noble/post-quantum, mlkem, crystals-kyber, node-forge, ssh2, jose) and Rust (rustls, rustls-post-quantum, aws-lc-rs, ring, ml-kem, ml-dsa, slh-dsa, pqcrypto, oqs, russh, openssl, libcrux). Every row has a source link (a changelog or release list where there is one, otherwise the registry page) and was checked on 6 December 2026. A library not in the table is not graded.

A lockfile entry is not proof that the code uses the library. Only a `warn` changes the exit code, and only with `--strict`. "Dependencies to update" at the end lists every `watch` and `warn` with the version to move to.

## Scores

Each service with a certificate or an encrypted session gets one family:

| Family | Meaning |
| --- | --- |
| pq-hybrid | A post-quantum algorithm paired with a classical one: `X25519MLKEM768`, `SecP256r1MLKEM768`, `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, an `ssh-mldsa44-ed25519` key, a certificate with a composite ML-DSA signature, or a PQ load balancer policy |
| pq-pure | Post-quantum with no classical half: ML-KEM-1024 on its own (CNSA 2.0 policies), a certificate with an ML-DSA or SLH-DSA key, or an ML-DSA or ML-KEM KMS key |
| elliptic | X25519, P-256, P-384, P-521, Ed25519 |
| rsa | RSA signatures or key exchange |
| old | SSL, TLS before 1.2, SHA-1, DSA, CBC, 3DES, RC4, SSH `ssh-rsa`, DH group1 |

Points run from 0 to 100. 80 and above is good. 36 to 79 is mixed. An alarm is capped at 35. The family stays the family of the negotiated session, so a hybrid handshake that still accepts TLS 1.0 is `pq-hybrid` and an alarm.

Hybrid key exchange scores 85 and pure ML-KEM key exchange scores 75. A hybrid stays safe if either half holds, which is why it is the default for TLS and SSH. Pure post-quantum is what CNSA 2.0 asks for, and it is the normal shape for signatures: an ML-DSA certificate or KMS key scores 90. The summary line counts the two families separately, for example `pq-hybrid 3  pq-pure 1`.

A certificate's family follows its own key. An EC leaf signed by an ML-DSA CA is `elliptic`: the issuer's signature is post-quantum, but the leaf key is still quantum-vulnerable, and the reason line says so. An ML-DSA leaf under an EC CA is `pq-pure`, with a note about the classical issuer. `pq-hybrid` is kept for composite signature names that carry both halves.

Plain RSA and a modern elliptic curve are not alarms by themselves. A public CA key that is ECDSA P-256 and still valid on 15 March 2027 is an alarm. A leaf that expires before that date is a renewal warning. A private P-256 CA is a warning, not the Chrome interstitial. The tool refuses to create a new P-256 CA or key.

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

`staticcheck` and `govulncheck` run through `go run` at pinned versions, so nothing needs installing. The end-to-end tests make a throwaway certificate and run Go TLS servers on 127.0.0.1, so they need no network. The ML-KEM ones need OpenSSL 3.5 or later: set `PQCHECK_OPENSSL=/opt/homebrew/bin/openssl` (or similar). They skip without it, unless `PQCHECK_REQUIRE_PQ=1`, which turns the skip into a failure. CI runs them on macOS with Homebrew OpenSSL. The legacy TLS 1.0, RSA key exchange, and TLS 1.3-only tests also run with LibreSSL.

Fuzz targets cover target parsing, `s_client` and `ssh -vv` output, SMTP and TDS replies, PEM and key files, ML-DSA seeds, and Terraform. A crash input found by the fuzzer is kept under `testdata/fuzz` as a regression test.

Push a tag such as `v0.2.0` to publish a release. The `release` workflow runs the checks, builds the four binaries with `make dist`, and attaches them with `SHA256SUMS`.

## Layout

`cmd/pqcheck` is the CLI. `internal/score` is the rubric. `internal/ready` is the dated provider list. `internal/probe` speaks TLS, STARTTLS, SSH, Redis, and SQL Server. `internal/tf` reads Terraform. `internal/deps` reads lockfiles and holds the library support table. `internal/gen` writes keys and certificates. There are no third-party modules.
