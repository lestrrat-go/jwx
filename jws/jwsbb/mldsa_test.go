//go:build go1.27

package jwsbb_test

import (
	"crypto"
	"crypto/mldsa"
	"io"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jws/jwsbb"
	"github.com/stretchr/testify/require"
)

type opaqueMLDSASigner struct {
	key  *mldsa.PrivateKey
	opts crypto.SignerOpts
}

func (s *opaqueMLDSASigner) Public() crypto.PublicKey { return s.key.Public() }

func (s *opaqueMLDSASigner) Sign(r io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.opts = opts
	return s.key.Sign(r, message, opts)
}

func TestMLDSAOpaqueSigner(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	signer := &opaqueMLDSASigner{key: key}
	message := []byte("opaque ML-DSA signer")
	const alg = "ML-DSA-65"

	signature, err := jwsbb.Sign(signer, alg, message, nil)
	require.NoError(t, err)
	opts, ok := signer.opts.(*mldsa.Options)
	require.True(t, ok)
	require.NotNil(t, opts)
	require.Empty(t, opts.Context)
	require.Zero(t, opts.HashFunc())
	require.NoError(t, jwsbb.Verify(signer, alg, message, signature))
	require.Error(t, jwsbb.Verify(signer, alg, []byte("different"), signature))

	contextOpts := &mldsa.Options{Context: "jwx-test"}
	signature, err = jwsbb.SignWithOpts(signer, alg, message, contextOpts, nil)
	require.NoError(t, err)
	require.Same(t, contextOpts, signer.opts)
	require.NoError(t, jwsbb.VerifyWithOpts(signer, alg, message, signature, contextOpts))
}
