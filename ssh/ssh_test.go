package sshkey_test

import (
	"crypto"
	"keypair/keypair"
	"testing"

	sshkey "keypair/ssh"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestEncodeToOpenSSH(t *testing.T) {
	t.Parallel()
	curves := map[keypair.Curve]string{
		keypair.ED25519: ssh.KeyAlgoED25519,
		keypair.P256:    ssh.KeyAlgoECDSA256,
		keypair.P384:    ssh.KeyAlgoECDSA384,
		keypair.P521:    ssh.KeyAlgoECDSA521,
	}

	for curve, algo := range curves {
		for _, passphrase := range []string{"", "s3cret"} {
			t.Run(curve.String()+"/passphrase="+passphrase, func(t *testing.T) {
				t.Parallel()
				pub, priv, err := keypair.GenerateECKeyPair(keypair.ECOpts{Curve: curve})
				require.NoError(t, err)

				pubLine, privPem, err := sshkey.EncodeToOpenSSH(pub, priv, sshkey.Opts{Comment: "me@host", Passphrase: passphrase})
				require.NoError(t, err)

				parsedPub, comment, _, _, err := ssh.ParseAuthorizedKey(pubLine)
				require.NoError(t, err)
				assert.Equal(t, algo, parsedPub.Type())
				assert.Equal(t, "me@host", comment)
				assert.Contains(t, string(privPem), "BEGIN OPENSSH PRIVATE KEY")

				var parsedPriv any
				if passphrase == "" {
					parsedPriv, err = ssh.ParseRawPrivateKey(privPem)
				} else {
					_, missingErr := ssh.ParseRawPrivateKey(privPem)
					var pme *ssh.PassphraseMissingError
					assert.ErrorAs(t, missingErr, &pme)
					parsedPriv, err = ssh.ParseRawPrivateKeyWithPassphrase(privPem, []byte(passphrase))
				}
				require.NoError(t, err)

				signer, ok := parsedPriv.(crypto.Signer)
				require.True(t, ok)
				roundTripPub, err := ssh.NewPublicKey(signer.Public())
				require.NoError(t, err)
				assert.Equal(t, parsedPub.Marshal(), roundTripPub.Marshal())
			})
		}
	}
}

func TestEncodeToOpenSSHWithoutComment(t *testing.T) {
	t.Parallel()
	pub, priv, err := keypair.GenerateECKeyPair(keypair.ECOpts{Curve: keypair.ED25519})
	require.NoError(t, err)

	pubLine, _, err := sshkey.EncodeToOpenSSH(pub, priv, sshkey.Opts{})
	require.NoError(t, err)

	_, comment, _, _, err := ssh.ParseAuthorizedKey(pubLine)
	require.NoError(t, err)
	assert.Empty(t, comment)
}

func TestDefaultFilename(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "id_ed25519", sshkey.DefaultFilename(keypair.ED25519))
	assert.Equal(t, "id_ecdsa", sshkey.DefaultFilename(keypair.P256))
	assert.Equal(t, "id_ecdsa", sshkey.DefaultFilename(keypair.P521))
}
