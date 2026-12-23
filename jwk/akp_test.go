package jwk

import (
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAKPThumbprintRequiresAlg(t *testing.T) {
	pub := []byte("pub-bytes")

	t.Run("public key without alg", func(t *testing.T) {
		k := newAKPPublicKey()
		require.NoError(t, k.Set(AKPPubKey, pub))
		_, err := k.Thumbprint(crypto.SHA256)
		require.Error(t, err)
	})

	t.Run("private key without alg", func(t *testing.T) {
		k := newAKPPrivateKey()
		require.NoError(t, k.Set(AKPPubKey, pub))
		require.NoError(t, k.Set(AKPPrivKey, []byte("priv-bytes")))
		_, err := k.Thumbprint(crypto.SHA256)
		require.Error(t, err)
	})
}
