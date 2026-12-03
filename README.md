# Keypair

Generate key pairs interactively and easy on the command line.


## Usage

```sh
make run            # or: go run .
ACCESSIBLE=1 make run   # screen-reader friendly, line-based prompts
```

First pick the kind of keypair, then the curve (ED25519, P-256, P-384 or P-521).

### TLS

Writes a PKCS#8 private key (`priv.key`) and a PKIX public key (`pub.pem`) in PEM format.
Optionally generates a Certificate Signing Request (`csr.pem`).

### SSH

Writes an OpenSSH private key and an `authorized_keys`-style public key.
The defaults follow `ssh-keygen`: `id_ed25519` / `id_ed25519.pub` for ED25519, `id_ecdsa` / `id_ecdsa.pub` for the NIST curves,
with `user@hostname` as the comment. The private key can be protected with a passphrase and is written with mode `0600`.
The summary shows the SHA256 fingerprint, matching `ssh-keygen -l`.
