package jwe

import (
	"crypto/ecdh"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHPKERFC9180PSKVector(t *testing.T) {
	decode := func(s string) []byte {
		t.Helper()
		v, err := hex.DecodeString(s)
		require.NoError(t, err)
		return v
	}
	key, err := ecdh.P256().NewPrivateKey(decode("438d8bcef33b89e0e9ae5eb0957c353c25a94584b0dd59c991372a75b43cb661"))
	require.NoError(t, err)
	enc := decode("04305d35563527bce037773d79a13deabed0e8e7cde61eecee403496959e89e4d0ca701726696d1485137ccb5341b3c1c7aaee90a4a02449725e744b1193b53b5f")
	info := decode("4f6465206f6e2061204772656369616e2055726e")
	aad := decode("436f756e742d30")
	ct := decode("90c4deb5b75318530194e4bb62f890b019b1397bbf9d0d6eb918890e1fb2be1ac2603193b60a49c2126b75d0eb")
	o := hpkeOptions{
		id:     decode("456e6e796e20447572696e206172616e204d6f726961"),
		secret: decode("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82"),
		pskSet: true,
	}
	got, err := hpkeOpen("HPKE-0", key, enc, info, aad, ct, o)
	require.NoError(t, err)
	require.Equal(t, decode("4265617574792069732074727574682c20747275746820626561757479"), got)
}
