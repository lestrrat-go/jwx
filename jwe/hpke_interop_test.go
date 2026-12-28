package jwe_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudflare/circl/hpke"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/stretchr/testify/require"
)

// This exercises JOSE serialization independently while using CIRCL for HPKE.
func TestHPKEPSKInterop(t *testing.T) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	id, secret := []byte{0, 2, 0}, []byte("fixture-psk-for-interop-check")
	payload := []byte("independent JOSE handling")
	b64 := base64.RawURLEncoding
	suite := hpke.NewSuite(hpke.KEM_P256_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
	kem, _, _ := suite.Params()
	info := []byte("JOSE-HPKE rcpt\xffA128GCM\xff")

	t.Run("jwx producer", func(t *testing.T) {
		wire, err := jwe.Encrypt(payload, jwe.WithContentEncryption(jwa.A128GCM()),
			jwe.WithKey(jwa.HPKE_0_KE(), key.PublicKey(), jwe.WithHPKEPSK(id, secret)))
		require.NoError(t, err)
		parts := strings.Split(string(wire), ".")
		require.Len(t, parts, 5)
		hdrBytes, err := b64.DecodeString(parts[0])
		require.NoError(t, err)
		var hdr struct {
			Alg   string `json:"alg"`
			Enc   string `json:"enc"`
			EK    string `json:"ek"`
			PSKID string `json:"psk_id"`
		}
		require.NoError(t, json.Unmarshal(hdrBytes, &hdr))
		require.Equal(t, "HPKE-0-KE", hdr.Alg)
		require.Equal(t, "A128GCM", hdr.Enc)
		gotID, err := b64.DecodeString(hdr.PSKID)
		require.NoError(t, err)
		require.Equal(t, id, gotID)
		enc, err := b64.DecodeString(hdr.EK)
		require.NoError(t, err)
		sealed, err := b64.DecodeString(parts[1])
		require.NoError(t, err)
		sk, err := kem.Scheme().UnmarshalBinaryPrivateKey(key.Bytes())
		require.NoError(t, err)
		receiver, err := suite.NewReceiver(sk, info)
		require.NoError(t, err)
		opener, err := receiver.SetupPSK(enc, secret, id)
		require.NoError(t, err)
		cek, err := opener.Open(sealed, nil)
		require.NoError(t, err)
		block, err := aes.NewCipher(cek)
		require.NoError(t, err)
		gcm, err := cipher.NewGCM(block)
		require.NoError(t, err)
		iv, err := b64.DecodeString(parts[2])
		require.NoError(t, err)
		ct, err := b64.DecodeString(parts[3])
		require.NoError(t, err)
		tag, err := b64.DecodeString(parts[4])
		require.NoError(t, err)
		plain, err := gcm.Open(nil, iv, append(ct, tag...), []byte(parts[0]))
		require.NoError(t, err)
		require.Equal(t, payload, plain)
	})

	t.Run("independent JOSE producer", func(t *testing.T) {
		pk, err := kem.Scheme().UnmarshalBinaryPublicKey(key.PublicKey().Bytes())
		require.NoError(t, err)
		sender, err := suite.NewSender(pk, info)
		require.NoError(t, err)
		enc, sealer, err := sender.SetupPSK(rand.Reader, secret, id)
		require.NoError(t, err)
		cek := make([]byte, 16)
		_, err = rand.Read(cek)
		require.NoError(t, err)
		sealed, err := sealer.Seal(cek, nil)
		require.NoError(t, err)
		hdr, err := json.Marshal(map[string]string{"alg": "HPKE-0-KE", "enc": "A128GCM", "ek": b64.EncodeToString(enc), "psk_id": b64.EncodeToString(id)})
		require.NoError(t, err)
		protected := b64.EncodeToString(hdr)
		block, err := aes.NewCipher(cek)
		require.NoError(t, err)
		gcm, err := cipher.NewGCM(block)
		require.NoError(t, err)
		iv := make([]byte, gcm.NonceSize())
		_, err = rand.Read(iv)
		require.NoError(t, err)
		ct := gcm.Seal(nil, iv, payload, []byte(protected))
		wire := strings.Join([]string{protected, b64.EncodeToString(sealed), b64.EncodeToString(iv), b64.EncodeToString(ct[:len(ct)-gcm.Overhead()]), b64.EncodeToString(ct[len(ct)-gcm.Overhead():])}, ".")
		plain, err := jwe.Decrypt([]byte(wire), jwe.WithKey(jwa.HPKE_0_KE(), key, jwe.WithHPKEPSK(id, secret)))
		require.NoError(t, err)
		require.Equal(t, payload, plain)
	})
}
