//go:build go1.27

package jws_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"io"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/stretchr/testify/require"
)

type mldsaOptionsSigner struct{ crypto.Signer }

// fieldOnlyKey exposes the jwk.Key API without AKP-specific accessors.
type fieldOnlyKey struct{ jwk.Key }

func (s mldsaOptionsSigner) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.Hash(0) {
		return nil, fmt.Errorf("expected unhashed signer options")
	}
	return s.Signer.Sign(random, message, opts)
}

func TestMLDSARefactorSignerVerification(t *testing.T) {
	for _, tc := range mldsaCases() {
		t.Run(tc.name, func(t *testing.T) {
			key, err := mldsa.GenerateKey(tc.params)
			require.NoError(t, err)
			signer := mldsaOptionsSigner{Signer: key}
			payload := []byte("opaque signer")
			signed, err := jws.Sign(payload, jws.WithKey(tc.alg, signer))
			require.NoError(t, err)
			verified, err := jws.Verify(signed, jws.WithKey(tc.alg, signer))
			require.NoError(t, err)
			require.Equal(t, payload, verified)

			verifier, err := jws.VerifierFor(jwa.MLDSA44())
			require.NoError(t, err)
			if tc.alg != jwa.MLDSA44() {
				require.ErrorContains(t, verifier.Verify(signer, payload, nil), "parameter set mismatch")
			}
		})
	}
}

func TestMLDSARefactorVerifiesPublicHalfOfInconsistentPrivateJWK(t *testing.T) {
	first, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	second, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	key, err := jwk.Import[jwk.Key](first)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.AKPPubKey, second.PublicKey().Bytes()))
	signed, err := jws.Sign([]byte("public half"), jws.WithKey(jwa.MLDSA65(), second))
	require.NoError(t, err)
	verified, err := jws.Verify(signed, jws.WithKey(jwa.MLDSA65(), key))
	require.NoError(t, err)
	require.Equal(t, []byte("public half"), verified)
}

func TestMLDSARefactorRejectsMalformedEd25519(t *testing.T) {
	signer, err := jws.SignerFor(jwa.MLDSA65())
	require.NoError(t, err)
	_, err = signer.Sign(ed25519.PrivateKey{1}, []byte("payload"))
	require.Error(t, err)
	verifier, err := jws.VerifierFor(jwa.MLDSA65())
	require.NoError(t, err)
	require.Error(t, verifier.Verify(ed25519.PrivateKey{1}, nil, nil))
}

func TestMLDSARefactorCustomJWK(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	jwkKey, err := jwk.Import[jwk.Key](key)
	require.NoError(t, err)
	wrapped := fieldOnlyKey{Key: jwkKey}
	payload := []byte("custom JWK")
	signed, err := jws.Sign(payload, jws.WithKey(jwa.MLDSA65(), wrapped))
	require.NoError(t, err)
	verified, err := jws.Verify(signed, jws.WithKey(jwa.MLDSA65(), wrapped))
	require.NoError(t, err)
	require.Equal(t, payload, verified)
}
