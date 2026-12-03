// Package sshkey encodes keypairs in the formats used by OpenSSH.
package sshkey

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"keypair/keypair"
	"os"
	"os/user"

	"golang.org/x/crypto/ssh"
)

// ErrPassphraseUnsupported is returned when a passphrase is requested for a
// key that can only be stored unencrypted, such as an ML-DSA key.
var ErrPassphraseUnsupported = errors.New("passphrase protection is not supported for ML-DSA SSH keys")

type Opts struct {
	Comment    string
	Passphrase string
}

// EncodeToOpenSSH returns the public key as an authorized_keys line and the
// private key as an OpenSSH PEM block, encrypted when a passphrase is set.
//
// ML-DSA private keys have no OpenSSH private key encoding (golang.org/x/crypto/ssh
// can neither write nor read one), so they are written as an unencrypted PKCS#8
// PEM block, which ssh.ParsePrivateKey accepts.
func EncodeToOpenSSH(publicKey crypto.PublicKey, privateKey crypto.PrivateKey, opts Opts) (pubLine []byte, privPem []byte, err error) {
	sshPub, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}

	pubLine = bytes.TrimSuffix(ssh.MarshalAuthorizedKey(sshPub), []byte("\n"))
	if opts.Comment != "" {
		pubLine = append(pubLine, ' ')
		pubLine = append(pubLine, opts.Comment...)
	}
	pubLine = append(pubLine, '\n')

	if mldsaKey, ok := privateKey.(*mldsa.PrivateKey); ok {
		if opts.Passphrase != "" {
			return nil, nil, ErrPassphraseUnsupported
		}

		der, err := x509.MarshalPKCS8PrivateKey(mldsaKey)
		if err != nil {
			return nil, nil, err
		}

		return pubLine, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}

	var block *pem.Block
	if opts.Passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(privateKey, opts.Comment, []byte(opts.Passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(privateKey, opts.Comment)
	}
	if err != nil {
		return nil, nil, err
	}

	return pubLine, pem.EncodeToMemory(block), nil
}

// Fingerprint returns the SHA256 fingerprint of the public key, as ssh-keygen -l shows it.
func Fingerprint(publicKey crypto.PublicKey) (string, error) {
	sshPub, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		return "", err
	}

	return ssh.FingerprintSHA256(sshPub), nil
}

// DefaultFilename returns the conventional private key filename for the
// algorithm: a curve name or a PQC algorithm name.
func DefaultFilename(algorithm string) string {
	switch algorithm {
	case keypair.ED25519.String():
		return "id_ed25519"
	case keypair.MLDSA44.String():
		return "id_mldsa44"
	case keypair.MLDSA65.String():
		return "id_mldsa65"
	case keypair.MLDSA87.String():
		return "id_mldsa87"
	default:
		return "id_ecdsa"
	}
}

// DefaultComment returns user@hostname, like ssh-keygen does.
func DefaultComment() string {
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}

	host, _ := os.Hostname()

	switch {
	case username != "" && host != "":
		return username + "@" + host
	case username != "":
		return username
	default:
		return host
	}
}
