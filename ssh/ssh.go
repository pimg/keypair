// Package sshkey encodes keypairs in the formats used by OpenSSH.
package sshkey

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"keypair/keypair"
	"os"
	"os/user"

	"golang.org/x/crypto/ssh"
)

type Opts struct {
	Comment    string
	Passphrase string
}

// EncodeToOpenSSH returns the public key as an authorized_keys line and the
// private key as an OpenSSH PEM block, encrypted when a passphrase is set.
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

// DefaultFilename returns the conventional OpenSSH private key filename for the curve.
func DefaultFilename(c keypair.Curve) string {
	if c == keypair.ED25519 {
		return "id_ed25519"
	}

	return "id_ecdsa"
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
