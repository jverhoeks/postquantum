# pqcheck

`pqcheck` looks at SSH, TLS, certificates, databases, Terraform, and AWS or Azure, then says what is post-quantum, what is still classical, and what is old enough to alarm.

It is a read-only checker plus a generator for a private ML-DSA certificate and a hybrid SSH key. It does not install trust anchors and it does not change cloud resources.

Key exchange and certificates are separate. Hybrid ML-KEM on a TLS connection is already possible in many places. An ML-DSA certificate is a different change, and several AWS services still cannot issue or present one.

Capability statements below were checked on 5 December 2026.

## Install

Go 1.27 or later. OpenSSH and OpenSSL are used when a check needs them. The AWS CLI and Azure CLI are used only by `cloud aws` and `cloud azure`.

```
go install github.com/jverhoeks/postquantum/cmd/pqcheck@latest
```

From this tree:

```
go build -o pqcheck ./cmd/pqcheck
```

## Commands

```
pqcheck doctor
pqcheck workstation [ssh-dir]
pqcheck server
pqcheck scan [ssh-dir]
pqcheck probe TARGET...
pqcheck ssh [DIR]
pqcheck certs [PATH...]
pqcheck roots [TARGET|FILE...]
pqcheck terraform [PATH]
pqcheck cloud status|aws|azure
pqcheck gen ssh [--type mldsa44-ed25519|ed25519|ecdsa-p384|rsa-4096]
pqcheck gen cert [--alg mldsa65|mldsa44|mldsa87|ec-p384|ec-p521|rsa-3072|rsa-4096]
```

`doctor` prints the provider list and the local SSH client. `workstation` adds user keys and local database clients. `server` looks at `sshd`, listeners, certificate directories, and database server settings. `scan` runs both. `cloud status` prints the capability list and does not call a cloud API.

Global flags: `--json`, `--strict`, `--no-save`, `--save-dir DIR`, `--timeout 10s`, `--openssl PATH`, `--bundle FILE`, `--sni NAME`, `--public`, `--private`.

### Probe targets

```
https://host          ssh://host           tls://host:port
smtp://host           smtps://host         imap://host
postgres://host       mysql://host         redis://host
rediss://host         mongodb://host       mssql://host
mqtts://host          host                 host:443
```

`host:22` is rejected. Use `ssh://host`. An IP address is probed without SNI unless you pass `--sni`.

`probe` negotiates the modern handshake, then asks whether the peer still accepts TLS 1.0, TLS 1.1, or a TLS 1.2 SHA-1 cipher. SSH records the server's offered algorithms. An offered `ssh-rsa` host key is an alarm even when the negotiated key is Ed25519.

## Scores

Each service with a certificate or an encrypted session gets one family:

| Family | Meaning |
| --- | --- |
| pq | Hybrid or pure post-quantum key exchange, or an ML-DSA or SLH-DSA signature |
| elliptic | X25519, P-256, P-384, P-521, Ed25519 |
| rsa | RSA signatures or key exchange |
| old | SSL, TLS before 1.2, SHA-1, DSA, CBC, 3DES, RC4, SSH `ssh-rsa`, DH group1 |

Points run from 0 to 100. 80 and above is good. 36 to 79 is mixed. An alarm is capped at 35. The family stays the family of the negotiated session, so a hybrid handshake that still accepts TLS 1.0 is `pq` and an alarm.

Plain RSA and a modern elliptic curve are not alarms by themselves. A public CA key that is ECDSA P-256 and still valid on 15 March 2027 is an alarm. A leaf that expires before that date is a renewal warning. A private P-256 CA is a warning, not the Chrome interstitial. The tool refuses to create a new P-256 CA or key.

## What is saved

Every command writes `pqcheck-data/<UTC time>-<command>.json` and appends `pqcheck-data/index.jsonl`. Override the directory with `--save-dir` or `PQCHECK_SAVE_DIR`. `--no-save` skips the file. `--json` prints the document on stdout and the path on stderr.

The file keeps public certificate PEM, subject alternative names, validity, days remaining, the chain, fingerprints, the negotiated protocol, group, and cipher, what old cryptography was still accepted, scores, and actions. It refuses to save a document that contains a private key. Passphrases and URL userinfo are redacted.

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

Private PKI can use these certificates now. Do not install the CA into a public trust store. Public web servers still need a certificate a browser already trusts.

## Exit codes

`0` when nothing failed. A watch, including ordinary elliptic or RSA, stays `0`. `1` when a finding is `fail`. `--strict` also exits `1` on `warn`, including the platform gaps in `cloud status`. Usage and tool errors exit `2`.

## Layout

`cmd/pqcheck` is the CLI. `internal/score` is the rubric. `internal/ready` is the dated provider list. `internal/probe` speaks TLS, STARTTLS, SSH, Redis, and SQL Server. `internal/tf` reads Terraform. `internal/gen` writes keys and certificates. There are no third-party modules.
