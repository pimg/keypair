package keypair_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"keypair/keypair"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateECKeyPair(t *testing.T) {
	t.Parallel()
	tests := []string{"P-256", "P-384", "P-521", "ED25519", "Unsupported"}
	for _, test := range tests {
		t.Run(test, func(t *testing.T) {
			t.Parallel()
			publicKey, privateKey, err := keypair.GenerateECKeyPair(keypair.ECOpts{Curve: keypair.Curve(test)})

			switch test {
			case "ED25519":
				assert.NotNil(t, publicKey)
				assert.NotNil(t, privateKey)
				assert.NoError(t, err)
				assert.IsType(t, ed25519.PublicKey{}, publicKey)
				assert.IsType(t, ed25519.PrivateKey{}, privateKey)
			case "Unsupported":
				assert.ErrorContains(t, err, "unsupported curve")
			default:
				assert.NotNil(t, publicKey)
				assert.NotNil(t, privateKey)
				assert.NoError(t, err)
				assert.IsType(t, &ecdsa.PublicKey{}, publicKey)
				assert.IsType(t, &ecdsa.PrivateKey{}, privateKey)
			}
		})
	}
}

func TestGeneratePQCKeyPair(t *testing.T) {
	t.Parallel()
	tests := map[keypair.PQCAlgorithm]mldsa.Parameters{
		keypair.MLDSA44: mldsa.MLDSA44(),
		keypair.MLDSA65: mldsa.MLDSA65(),
		keypair.MLDSA87: mldsa.MLDSA87(),
	}
	for alg, params := range tests {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			publicKey, privateKey, err := keypair.GeneratePQCKeyPair(alg)
			require.NoError(t, err)
			require.IsType(t, &mldsa.PublicKey{}, publicKey)
			require.IsType(t, &mldsa.PrivateKey{}, privateKey)
			assert.Equal(t, params, publicKey.(*mldsa.PublicKey).Parameters())

			pubPem, privPem, err := keypair.EncodeToPEM(publicKey, privateKey)
			require.NoError(t, err)

			privBlock, _ := pem.Decode(privPem)
			parsedPriv, err := x509.ParsePKCS8PrivateKey(privBlock.Bytes)
			require.NoError(t, err)
			assert.True(t, privateKey.(*mldsa.PrivateKey).Equal(parsedPriv))

			pubBlock, _ := pem.Decode(pubPem)
			parsedPub, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
			require.NoError(t, err)
			assert.True(t, publicKey.(*mldsa.PublicKey).Equal(parsedPub))
		})
	}

	t.Run("Unsupported", func(t *testing.T) {
		t.Parallel()
		_, _, err := keypair.GeneratePQCKeyPair("SLH-DSA")
		assert.ErrorContains(t, err, "unsupported algorithm")
	})
}
