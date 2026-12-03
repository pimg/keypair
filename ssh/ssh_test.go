package sshkey_test

import (
	"crypto"
	"crypto/rand"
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
	assert.Equal(t, "id_ed25519", sshkey.DefaultFilename(keypair.ED25519.String()))
	assert.Equal(t, "id_ecdsa", sshkey.DefaultFilename(keypair.P256.String()))
	assert.Equal(t, "id_ecdsa", sshkey.DefaultFilename(keypair.P521.String()))
	assert.Equal(t, "id_mldsa44", sshkey.DefaultFilename(keypair.MLDSA44.String()))
	assert.Equal(t, "id_mldsa65", sshkey.DefaultFilename(keypair.MLDSA65.String()))
	assert.Equal(t, "id_mldsa87", sshkey.DefaultFilename(keypair.MLDSA87.String()))
}

func TestEncodeToOpenSSHMLDSA(t *testing.T) {
	t.Parallel()
	algos := map[keypair.PQCAlgorithm]string{
		keypair.MLDSA44: ssh.KeyAlgoMLDSA44,
		keypair.MLDSA65: ssh.KeyAlgoMLDSA65,
		keypair.MLDSA87: ssh.KeyAlgoMLDSA87,
	}

	for alg, keyType := range algos {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			pub, priv, err := keypair.GeneratePQCKeyPair(alg)
			require.NoError(t, err)

			pubLine, privPem, err := sshkey.EncodeToOpenSSH(pub, priv, sshkey.Opts{Comment: "me@host"})
			require.NoError(t, err)
			assert.Contains(t, string(privPem), "BEGIN PRIVATE KEY")

			parsedPub, comment, _, _, err := ssh.ParseAuthorizedKey(pubLine)
			require.NoError(t, err)
			assert.Equal(t, keyType, parsedPub.Type())
			assert.Equal(t, "me@host", comment)

			signer, err := ssh.ParsePrivateKey(privPem)
			require.NoError(t, err)
			assert.Equal(t, parsedPub.Marshal(), signer.PublicKey().Marshal())

			data := []byte("authenticate me")
			sig, err := signer.Sign(rand.Reader, data)
			require.NoError(t, err)
			assert.NoError(t, parsedPub.Verify(data, sig))

			fingerprint, err := sshkey.Fingerprint(pub)
			require.NoError(t, err)
			assert.Equal(t, ssh.FingerprintSHA256(parsedPub), fingerprint)
		})
	}

	t.Run("passphrase unsupported", func(t *testing.T) {
		t.Parallel()
		pub, priv, err := keypair.GeneratePQCKeyPair(keypair.MLDSA65)
		require.NoError(t, err)

		_, _, err = sshkey.EncodeToOpenSSH(pub, priv, sshkey.Opts{Passphrase: "s3cret"})
		assert.ErrorIs(t, err, sshkey.ErrPassphraseUnsupported)
	})
}
