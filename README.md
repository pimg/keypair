# Keypair

Keypair is an interactive command-line tool for generating key pairs. It walks you through a few prompts
and writes TLS keys (PEM, with an optional Certificate Signing Request) or SSH keys (OpenSSH format).
It supports both classic elliptic-curve algorithms and the post-quantum signature scheme ML-DSA.

## Installation

Building requires **Go 1.27.4 or newer** (for `crypto/mldsa`).

```sh
git clone https://github.com/pimg/keypair.git
cd keypair
make build          # builds the ./keygen binary
```

Or build it directly with Go:

```sh
go build -o keygen .
```

Move the `keygen` binary to a directory on your `PATH` (for example `~/go/bin` or `/usr/local/bin`) to use it from anywhere.

## Usage

```sh
keygen                  # run the built binary
make run                # or run from source: go run .
ACCESSIBLE=1 keygen     # screen-reader friendly, line-based prompts
```

The tool asks, in order:

1. **Key type:** TLS or SSH.
2. **Algorithm family:** PQC or ECC (legacy), followed by the specific algorithm or curve.
3. **Filenames** for the private and public key (press Enter to accept the default).
4. Depending on the key type:
   - **TLS:** whether to generate a CSR, and if so its subject fields (CN, Email, C, S, L, O, OU) and filename.
   - **SSH:** a comment (default `user@hostname`) and an optional passphrase.
5. A final confirmation, after which the keys are generated and a summary is shown.

### TLS output

| File       | Default    | Format                    |
|------------|------------|---------------------------|
| Private key | `priv.key` | PKCS#8, PEM               |
| Public key  | `pub.pem`  | PKIX, PEM                 |
| CSR (optional) | `csr.pem` | PKCS#10, PEM           |

### SSH output

Writes an OpenSSH private key (mode `0600`; ML-DSA keys differ, see the caveats below) and an `authorized_keys`-style public key.
Default filenames follow `ssh-keygen`: `id_ed25519`, `id_ecdsa` or `id_mldsa44/65/87`, with the public key at the same name plus `.pub`.
The summary shows the SHA256 fingerprint, matching `ssh-keygen -l`.

## Supported key types and algorithms

| Family       | Algorithm  | Security level   | TLS | SSH |
|--------------|------------|------------------|-----|-----|
| PQC          | ML-DSA-44  | NIST level 2     | ✓   | ✓ (see caveats) |
| PQC          | ML-DSA-65  | NIST level 3 (recommended) | ✓ | ✓ (see caveats) |
| PQC          | ML-DSA-87  | NIST level 5     | ✓   | ✓ (see caveats) |
| ECC (legacy) | ED25519    | ~128-bit         | ✓   | ✓ |
| ECC (legacy) | P-256      | ~128-bit         | ✓   | ✓ |
| ECC (legacy) | P-384      | ~192-bit         | ✓   | ✓ |
| ECC (legacy) | P-521      | ~256-bit         | ✓   | ✓ |

ML-DSA is the post-quantum signature scheme from FIPS 204, provided by Go's `crypto/mldsa`.

### Post-quantum (ML-DSA) caveats

- **TLS:** ML-DSA keys are written as standard PKCS#8 / PKIX PEM, and CSRs are signed with ML-DSA
  (OIDs from RFC 9881). Tools need ML-DSA support to read them, e.g. OpenSSL 3.5+ or Go 1.27+.
- **SSH:** the public key uses the `ssh-mldsa-44/65/87` key types from
  [draft-sfluhrer-ssh-mldsa](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa), as implemented by
  `golang.org/x/crypto/ssh`. There is no OpenSSH private key encoding for ML-DSA yet, so the private key
  is written as **unencrypted PKCS#8** (mode `0600`) and passphrases are not offered.
  These keys work with Go `x/crypto/ssh` clients and servers, but not with OpenSSH. OpenSSH 10.6 and later
  support a *hybrid* post-quantum key type, `ssh-mldsa44-ed25519` (`ssh-keygen -t mldsa44-ed25519`), which combines
  ML-DSA-44 with Ed25519. That is a different key type from the pure ML-DSA keys this tool generates, and
  keypair does not generate it yet.

## TODO

- [ ] Add the hybrid `ssh-mldsa44-ed25519` SSH key type (ML-DSA-44 + Ed25519), supported by OpenSSH 10.6+.
  Waiting for `golang.org/x/crypto/ssh` support: proposal [golang/go#82315](https://github.com/golang/go/issues/82315)
  (likely accept as of 2026-12-02), implementation in [CL 848605](https://go.dev/cl/848605) / [CL 869421](https://go.dev/cl/869421).
  Once released, bump `golang.org/x/crypto`, use `ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)` and
  `ssh.MarshalPrivateKey` (OpenSSH format, passphrase supported), and update the caveats above.
