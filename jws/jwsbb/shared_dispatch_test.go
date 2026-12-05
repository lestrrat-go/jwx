package jwsbb_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws/jwsbb"
	"github.com/stretchr/testify/require"
)

type opaqueDispatchSigner struct {
	crypto.Signer

	public any
}

func (s opaqueDispatchSigner) Public() crypto.PublicKey { return s.public }

type failedDispatchSigner struct{ crypto.Signer }

func (s failedDispatchSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signer failed")
}

func TestSharedDispatchKeyForms(t *testing.T) {
	const rsaAlgorithm = "RS256"
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaJWK, err := jwk.Import[jwk.Key](rsaKey)
	require.NoError(t, err)
	ecJWK, err := jwk.Import[jwk.Key](ecKey)
	require.NoError(t, err)

	for _, tc := range []struct {
		alg         string
		sign        []any
		verify      []any
		rejected    any
		wrongFamily any
	}{
		{rsaAlgorithm, []any{rsaKey, *rsaKey, rsaJWK, opaqueDispatchSigner{rsaKey, &rsaKey.PublicKey}},
			[]any{rsaKey, *rsaKey, &rsaKey.PublicKey, rsaKey.PublicKey, rsaJWK},
			opaqueDispatchSigner{rsaKey, rsaKey.PublicKey}, ecKey},
		{"PS256", []any{rsaKey, *rsaKey, rsaJWK, opaqueDispatchSigner{rsaKey, &rsaKey.PublicKey}},
			[]any{rsaKey, *rsaKey, &rsaKey.PublicKey, rsaKey.PublicKey, rsaJWK},
			opaqueDispatchSigner{rsaKey, rsaKey.PublicKey}, ecKey},
		{"ES256", []any{ecKey, *ecKey, ecJWK, opaqueDispatchSigner{ecKey, &ecKey.PublicKey}},
			[]any{ecKey, *ecKey, &ecKey.PublicKey, ecKey.PublicKey, ecJWK},
			opaqueDispatchSigner{ecKey, ecKey.PublicKey}, rsaKey},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			payload := []byte("shared dispatch")
			for _, key := range tc.sign {
				sig, err := jwsbb.Sign(key, tc.alg, payload, nil)
				require.NoError(t, err)
				for _, verifyKey := range tc.verify {
					require.NoError(t, jwsbb.Verify(verifyKey, tc.alg, payload, sig))
				}
				require.Error(t, jwsbb.Verify(tc.verify[0], tc.alg, []byte("other"), sig))
			}
			_, err := jwsbb.Sign(tc.rejected, tc.alg, payload, nil)
			require.Error(t, err)
			require.Error(t, jwsbb.Verify(tc.rejected, tc.alg, payload, nil))
			_, err = jwsbb.Sign(tc.wrongFamily, tc.alg, payload, nil)
			require.Error(t, err)
			require.Error(t, jwsbb.Verify(tc.wrongFamily, tc.alg, payload, nil))
			_, err = jwsbb.Sign(failedDispatchSigner{tc.sign[0].(crypto.Signer)}, tc.alg, payload, nil)
			require.ErrorContains(t, err, "signer failed")
		})
	}
}
