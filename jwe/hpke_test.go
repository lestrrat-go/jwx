package jwe_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

// hpkeAlgKey pairs an HPKE-KE algorithm with a function that generates the
// appropriate key pair (public key for encrypt, private key for decrypt).
type hpkeAlgKey struct {
	alg     jwa.KeyEncryptionAlgorithm
	genPriv func(t *testing.T) *ecdh.PrivateKey
}

// These vectors are from draft-ietf-jose-hpke-encrypt-22, Appendix A.
func TestHPKEDraft22Vectors(t *testing.T) {
	data, err := os.ReadFile("testdata/hpke-draft22.json")
	require.NoError(t, err)
	var vectors []struct {
		Alg       string          `json:"alg"`
		JWK       json.RawMessage `json:"jwk"`
		Compact   string          `json:"compact"`
		Flattened json.RawMessage `json:"flattened"`
	}
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.Len(t, vectors, 11)
	const want = "40f8c64c1eaaabec674c37469b1137cd1d1d4e8999b72ee6d03e77fabfcd99b4"
	for _, v := range vectors {
		t.Run(v.Alg, func(t *testing.T) {
			key, err := jwk.ParseKey(v.JWK)
			require.NoError(t, err)
			alg, ok := jwa.LookupKeyEncryptionAlgorithm(v.Alg)
			require.True(t, ok)
			for _, input := range [][]byte{[]byte(v.Compact), v.Flattened} {
				plaintext, err := jwe.Decrypt(input, jwe.WithKey(alg, key))
				require.NoError(t, err)
				sum := sha256.Sum256(plaintext)
				require.Equal(t, want, fmt.Sprintf("%x", sum))
			}
		})
	}
}

type testPSKResolver struct{ id, secret []byte }

func (r testPSKResolver) ResolveHPKEPSK(_ context.Context, id []byte) ([]byte, error) {
	if string(id) != string(r.id) {
		return nil, fmt.Errorf("unknown PSK")
	}
	return r.secret, nil
}

type testInfoResolver struct{ info []byte }

func (r testInfoResolver) ResolveHPKEInfo(_ context.Context, _ jwe.Recipient, _ *jwe.Message) ([]byte, error) {
	return r.info, nil
}

func TestHPKEOptions(t *testing.T) {
	priv := genP256(t)
	id, secret, info := []byte{0, 1, 2}, []byte("fixture-secret"), []byte{4, 0, 5}
	for _, alg := range []jwa.KeyEncryptionAlgorithm{jwa.HPKE_0_KE(), jwa.HPKE_0()} {
		t.Run(alg.String(), func(t *testing.T) {
			msg, err := jwe.Encrypt([]byte("test"), jwe.WithJSON(), jwe.WithAuthenticateData([]byte("aad")),
				jwe.WithKey(alg, priv.PublicKey(), jwe.WithHPKEPSK(id, secret), jwe.WithHPKEInfo(info)))
			require.NoError(t, err)
			plain, err := jwe.Decrypt(msg, jwe.WithKey(alg, priv), jwe.WithHPKEPSKResolver(testPSKResolver{id, secret}), jwe.WithHPKEInfoResolver(testInfoResolver{info}))
			require.NoError(t, err)
			require.Equal(t, []byte("test"), plain)
			jkey, err := jwk.Import[jwk.Key](priv)
			require.NoError(t, err)
			set := jwk.NewSet()
			require.NoError(t, set.AddKey(jkey))
			plain, err = jwe.Decrypt(msg, jwe.WithKeySet(set, jwe.WithRequireKid(false)), jwe.WithHPKEPSKResolver(testPSKResolver{id, secret}), jwe.WithHPKEInfoResolver(testInfoResolver{info}))
			require.NoError(t, err)
			require.Equal(t, []byte("test"), plain)
			_, err = jwe.Decrypt(msg, jwe.WithKey(alg, priv))
			require.Error(t, err)
			_, err = jwe.Decrypt(msg, jwe.WithKey(alg, priv, jwe.WithHPKEPSK(id, []byte("wrong")), jwe.WithHPKEInfo(info)))
			require.Error(t, err)
			_, err = jwe.Decrypt(msg, jwe.WithKey(alg, priv, jwe.WithHPKEPSK(id, secret)), jwe.WithHPKEPSKResolver(testPSKResolver{id, secret}))
			require.Error(t, err)
		})
	}
}

func hpkeTestCases() []hpkeAlgKey {
	return []hpkeAlgKey{
		{jwa.HPKE_0_KE(), genP256},
		{jwa.HPKE_1_KE(), genP384},
		{jwa.HPKE_2_KE(), genP521},
		{jwa.HPKE_3_KE(), genX25519},
		{jwa.HPKE_4_KE(), genX25519},
		{jwa.HPKE_7_KE(), genP256},
	}
}

func genP256(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return k
}

func genP384(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return k
}

func genP521(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.P521().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return k
}

func genX25519(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return k
}

func TestHPKE(t *testing.T) {
	payload := []byte("Hello, HPKE world!")

	t.Run("round-trip per algorithm", func(t *testing.T) {
		for _, tc := range hpkeTestCases() {
			t.Run(tc.alg.String(), func(t *testing.T) {
				priv := tc.genPriv(t)
				pub := priv.PublicKey()

				encrypted, err := jwe.Encrypt(payload,
					jwe.WithKey(tc.alg, pub),
					jwe.WithContentEncryption(jwa.A256GCM()),
				)
				require.NoError(t, err, "Encrypt should succeed")

				decrypted, err := jwe.Decrypt(encrypted,
					jwe.WithKey(tc.alg, priv),
				)
				require.NoError(t, err, "Decrypt should succeed")
				require.Equal(t, payload, decrypted)
			})
		}
	})

	t.Run("with different content encryption algorithms", func(t *testing.T) {
		calgs := []jwa.ContentEncryptionAlgorithm{
			jwa.A128GCM(),
			jwa.A192GCM(),
			jwa.A256GCM(),
			jwa.A128CBC_HS256(),
			jwa.A256CBC_HS512(),
		}

		// Use HPKE-0-KE (P-256) as representative
		priv := genP256(t)
		pub := priv.PublicKey()

		for _, calg := range calgs {
			t.Run(calg.String(), func(t *testing.T) {
				encrypted, err := jwe.Encrypt(payload,
					jwe.WithKey(jwa.HPKE_0_KE(), pub),
					jwe.WithContentEncryption(calg),
				)
				require.NoError(t, err, "Encrypt should succeed")

				decrypted, err := jwe.Decrypt(encrypted,
					jwe.WithKey(jwa.HPKE_0_KE(), priv),
				)
				require.NoError(t, err, "Decrypt should succeed")
				require.Equal(t, payload, decrypted)
			})
		}
	})

	t.Run("compact serialization round-trip", func(t *testing.T) {
		priv := genP256(t)
		pub := priv.PublicKey()

		encrypted, err := jwe.Encrypt(payload,
			jwe.WithKey(jwa.HPKE_0_KE(), pub),
			jwe.WithContentEncryption(jwa.A128GCM()),
		)
		require.NoError(t, err)

		// Parse the compact serialization
		msg, err := jwe.Parse(encrypted)
		require.NoError(t, err, "Parse should succeed")

		// Verify algorithm in protected headers
		alg, ok := msg.ProtectedHeaders().Algorithm()
		require.True(t, ok)
		require.Equal(t, jwa.HPKE_0_KE(), alg)

		// Decrypt from parsed message
		decrypted, err := jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.HPKE_0_KE(), priv),
		)
		require.NoError(t, err)
		require.Equal(t, payload, decrypted)
	})

	t.Run("ek header is present", func(t *testing.T) {
		priv := genP256(t)
		pub := priv.PublicKey()

		encrypted, err := jwe.Encrypt(payload,
			jwe.WithKey(jwa.HPKE_0_KE(), pub),
			jwe.WithContentEncryption(jwa.A128GCM()),
		)
		require.NoError(t, err)

		msg, err := jwe.Parse(encrypted)
		require.NoError(t, err)

		// The "ek" (encapsulated key) should be present in recipient headers
		// or merged headers
		recipients := msg.Recipients()
		require.Len(t, recipients, 1)

		// Check that encapsulated key is set somewhere in the headers
		hdr := recipients[0].Headers()
		ek, ok := hdr.EncapsulatedKey()
		require.True(t, ok, "encapsulated key should be present in recipient headers")
		require.NotEmpty(t, ek, "encapsulated key should not be empty")
	})

	t.Run("wrong key type fails", func(t *testing.T) {
		// Encrypt with P-256 (HPKE-0-KE), try to decrypt with X25519 key
		privP256 := genP256(t)
		pubP256 := privP256.PublicKey()

		encrypted, err := jwe.Encrypt(payload,
			jwe.WithKey(jwa.HPKE_0_KE(), pubP256),
			jwe.WithContentEncryption(jwa.A256GCM()),
		)
		require.NoError(t, err)

		privX25519 := genX25519(t)
		_, err = jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.HPKE_0_KE(), privX25519),
		)
		require.Error(t, err, "Decrypt with wrong key curve should fail")
	})

	t.Run("wrong algorithm for key fails decrypt", func(t *testing.T) {
		// Encrypt with HPKE-0-KE (P-256), try to decrypt with HPKE-3-KE (X25519)
		privP256 := genP256(t)
		pubP256 := privP256.PublicKey()

		encrypted, err := jwe.Encrypt(payload,
			jwe.WithKey(jwa.HPKE_0_KE(), pubP256),
			jwe.WithContentEncryption(jwa.A256GCM()),
		)
		require.NoError(t, err)

		privX25519 := genX25519(t)
		_, err = jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.HPKE_3_KE(), privX25519),
		)
		require.Error(t, err, "Decrypt with wrong algorithm should fail")
	})

	t.Run("ecdsa key works", func(t *testing.T) {
		// HPKE-0-KE uses P-256; test that *ecdsa.PrivateKey also works
		ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		encrypted, err := jwe.Encrypt(payload,
			jwe.WithKey(jwa.HPKE_0_KE(), &ecdsaPriv.PublicKey),
			jwe.WithContentEncryption(jwa.A256GCM()),
		)
		require.NoError(t, err, "Encrypt with *ecdsa.PublicKey should succeed")

		decrypted, err := jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.HPKE_0_KE(), ecdsaPriv),
		)
		require.NoError(t, err, "Decrypt with *ecdsa.PrivateKey should succeed")
		require.Equal(t, payload, decrypted)
	})

	t.Run("jwk.Key integration", func(t *testing.T) {
		priv := genP256(t)
		pub := priv.PublicKey()

		// Import into JWK
		privJWK, err := jwk.Import[jwk.Key](priv)
		require.NoError(t, err)

		pubJWK, err := jwk.Import[jwk.Key](pub)
		require.NoError(t, err)

		encrypted, err := jwe.Encrypt(payload,
			jwe.WithKey(jwa.HPKE_0_KE(), pubJWK),
			jwe.WithContentEncryption(jwa.A256GCM()),
		)
		require.NoError(t, err, "Encrypt with jwk.Key should succeed")

		decrypted, err := jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.HPKE_0_KE(), privJWK),
		)
		require.NoError(t, err, "Decrypt with jwk.Key should succeed")
		require.Equal(t, payload, decrypted)
	})
}

func TestHPKEPSKRoundTrip(t *testing.T) {
	priv := genP256(t)
	id := []byte{0, 1, 2}
	secret := []byte("fixture-psk-for-roundtrip-only")
	plaintext := []byte("PSK round trip")
	encrypted, err := jwe.Encrypt(plaintext,
		jwe.WithKey(jwa.HPKE_0_KE(), priv.PublicKey(), jwe.WithHPKEPSK(id, secret)),
		jwe.WithContentEncryption(jwa.A128GCM()),
	)
	require.NoError(t, err)
	decrypted, err := jwe.Decrypt(encrypted,
		jwe.WithKey(jwa.HPKE_0_KE(), priv, jwe.WithHPKEPSK(id, secret)),
	)
	require.NoError(t, err)
	require.Equal(t, plaintext, decrypted)
}

func TestHPKEIntegratedRoundTrip(t *testing.T) {
	priv := genP256(t)
	id := []byte{0, 1, 2}
	secret := []byte("fixture-psk-for-roundtrip-only")
	plaintext := []byte("integrated round trip")
	encrypted, err := jwe.Encrypt(plaintext,
		jwe.WithKey(jwa.HPKE_0(), priv.PublicKey(), jwe.WithHPKEPSK(id, secret)),
	)
	require.NoError(t, err)
	decrypted, err := jwe.Decrypt(encrypted,
		jwe.WithKey(jwa.HPKE_0(), priv, jwe.WithHPKEPSK(id, secret)),
	)
	require.NoError(t, err)
	require.Equal(t, plaintext, decrypted)
}

func TestHPKEMultipleRecipients(t *testing.T) {
	priv := genP256(t)
	id, secret, info := []byte{0, 7}, []byte("fixture-psk-multiple"), []byte{0, 2, 0}
	other := []byte("0123456789abcdef")
	payload := []byte("two recipients")
	msg, err := jwe.Encrypt(payload, jwe.WithJSON(),
		jwe.WithKey(jwa.HPKE_0_KE(), priv.PublicKey(), jwe.WithHPKEPSK(id, secret), jwe.WithHPKEInfo(info)),
		jwe.WithKey(jwa.A128KW(), other),
	)
	require.NoError(t, err)
	plain, err := jwe.Decrypt(msg, jwe.WithKey(jwa.HPKE_0_KE(), priv, jwe.WithHPKEPSK(id, secret), jwe.WithHPKEInfo(info)))
	require.NoError(t, err)
	require.Equal(t, payload, plain)
	plain, err = jwe.Decrypt(msg, jwe.WithKey(jwa.A128KW(), other))
	require.NoError(t, err)
	require.Equal(t, payload, plain)
}

func TestHPKEOptionValidation(t *testing.T) {
	priv := genP256(t)
	id, secret := []byte("fixture-id"), []byte("fixture-secret")
	for _, alg := range []jwa.KeyEncryptionAlgorithm{jwa.HPKE_0_KE(), jwa.HPKE_0()} {
		t.Run(alg.String(), func(t *testing.T) {
			_, err := jwe.Encrypt(nil, jwe.WithKey(alg, priv.PublicKey(), jwe.WithHPKEPSK(nil, secret)))
			require.Error(t, err)
			_, err = jwe.Encrypt(nil, jwe.WithKey(alg, priv.PublicKey(), jwe.WithHPKEPSK(id, secret), jwe.WithHPKEPSK(id, []byte("other"))))
			require.Error(t, err)
			base, err := jwe.Encrypt([]byte("base"), jwe.WithKey(alg, priv.PublicKey()))
			require.NoError(t, err)
			_, err = jwe.Decrypt(base, jwe.WithKey(alg, priv), jwe.WithHPKEPSKResolver(nil))
			require.Error(t, err)
			_, err = jwe.Decrypt(base, jwe.WithKey(alg, priv), jwe.WithHPKEInfoResolver(nil))
			require.Error(t, err)
			_, err = jwe.Decrypt(base, jwe.WithKey(alg, priv, jwe.WithHPKEPSK(id, secret)))
			require.Error(t, err)
			msg, err := jwe.Encrypt([]byte("psk"), jwe.WithKey(alg, priv.PublicKey(), jwe.WithHPKEPSK(id, secret)))
			require.NoError(t, err)
			_, err = jwe.Decrypt(msg, jwe.WithKey(alg, priv, jwe.WithHPKEPSK([]byte("other"), secret)))
			require.Error(t, err)
			require.ErrorIs(t, err, jwe.HPKEError())
			_, err = jwe.Decrypt(msg, jwe.WithKey(alg, priv, jwe.WithHPKEInfo(nil)), jwe.WithHPKEInfoResolver(testInfoResolver{}))
			require.Error(t, err)
		})
	}
}

type legacyHPKEKey struct {
	cek   []byte
	calls int
}

func (k *legacyHPKEKey) EncryptHPKE(cek []byte, _, _ string) ([]byte, []byte, error) {
	k.calls++
	k.cek = append([]byte(nil), cek...)
	return []byte("sealed-fixture"), []byte("enc-fixture"), nil
}

func (k *legacyHPKEKey) DecryptHPKE(_ []byte, _, _ string, _ []byte) ([]byte, error) {
	k.calls++
	return append([]byte(nil), k.cek...), nil
}

func TestHPKELegacyExtension(t *testing.T) {
	key := &legacyHPKEKey{}
	msg, err := jwe.Encrypt([]byte("legacy"), jwe.WithKey(jwa.HPKE_0_KE(), key))
	require.NoError(t, err)
	plain, err := jwe.Decrypt(msg, jwe.WithKey(jwa.HPKE_0_KE(), key))
	require.NoError(t, err)
	require.Equal(t, []byte("legacy"), plain)
	calls := key.calls
	_, err = jwe.Encrypt(nil, jwe.WithKey(jwa.HPKE_0_KE(), key, jwe.WithHPKEPSK([]byte("id"), []byte("secret"))))
	require.Error(t, err)
	require.Equal(t, calls, key.calls)
	_, err = jwe.Decrypt(msg, jwe.WithKey(jwa.HPKE_0_KE(), key, jwe.WithHPKEPSK([]byte("id"), []byte("secret"))))
	require.Error(t, err)
	require.Equal(t, calls, key.calls)
}

func TestHPKEIntegratedRejectsUnprotectedParameters(t *testing.T) {
	priv := genP256(t)
	id, secret := []byte("fixture-id"), []byte("fixture-secret")
	wire, err := jwe.Encrypt([]byte("test"), jwe.WithJSON(), jwe.WithKey(jwa.HPKE_0(), priv.PublicKey(), jwe.WithHPKEPSK(id, secret)))
	require.NoError(t, err)
	var msg map[string]any
	require.NoError(t, json.Unmarshal(wire, &msg))
	msg["header"] = map[string]string{"psk_id": "Zml4dHVyZS1pZA"}
	altered, err := json.Marshal(msg)
	require.NoError(t, err)
	_, err = jwe.Decrypt(altered, jwe.WithKey(jwa.HPKE_0(), priv, jwe.WithHPKEPSK(id, secret)))
	require.Error(t, err)
}
