package csr_test

import (
	"crypto"
	"crypto/x509"
	"keypair/csr"
	"keypair/keypair"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateCSR(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		curve    keypair.Curve
		pqc      keypair.PQCAlgorithm
		expected x509.SignatureAlgorithm
	}{
		{name: "P-256", curve: keypair.P256, expected: x509.ECDSAWithSHA256},
		{name: "ED25519", curve: keypair.ED25519, expected: x509.PureEd25519},
		{name: "ML-DSA-44", pqc: keypair.MLDSA44, expected: x509.MLDSA44},
		{name: "ML-DSA-65", pqc: keypair.MLDSA65, expected: x509.MLDSA65},
		{name: "ML-DSA-87", pqc: keypair.MLDSA87, expected: x509.MLDSA87},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var (
				privateKey crypto.PrivateKey
				err        error
			)
			if test.pqc != "" {
				_, privateKey, err = keypair.GeneratePQCKeyPair(test.pqc)
			} else {
				_, privateKey, err = keypair.GenerateECKeyPair(keypair.ECOpts{Curve: test.curve})
			}
			require.NoError(t, err)

			req, err := csr.GenerateCSR(csr.CSRArgs{
				PrivateKey: privateKey,
				Curve:      test.curve,
				PQC:        test.pqc,
				CN:         "example.com",
			})
			require.NoError(t, err)
			assert.Equal(t, test.expected, req.SignatureAlgorithm)
			assert.Equal(t, "example.com", req.Subject.CommonName)
			assert.NoError(t, req.CheckSignature())
		})
	}
}

func TestGenerateCSRUnknownPQC(t *testing.T) {
	t.Parallel()
	_, privateKey, err := keypair.GeneratePQCKeyPair(keypair.MLDSA65)
	require.NoError(t, err)

	_, err = csr.GenerateCSR(csr.CSRArgs{PrivateKey: privateKey, PQC: "SLH-DSA"})
	assert.ErrorContains(t, err, "unknown PQC algorithm")
}
