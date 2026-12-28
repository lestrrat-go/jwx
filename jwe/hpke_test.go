package jwe_test

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

func TestHPKERejectsPSKID(t *testing.T) {
	alg := jwa.HPKE_0_KE()
	priv := genP256(t)
	payload := []byte("base mode")
	for _, value := range [][]byte{{}, {1}} {
		for _, location := range []string{"protected", "recipient"} {
			t.Run(fmt.Sprintf("encrypt/%s/%x", location, value), func(t *testing.T) {
				h := jwe.NewHeaders()
				require.NoError(t, h.Set(jwe.PSKIDKey, value))
				called := false
				custom := jwe.KeyEncryptFunc{Alg: alg, Encrypt: func([]byte) ([]byte, error) {
					called = true
					return nil, nil
				}}
				for _, key := range []any{priv.PublicKey(), custom} {
					opts := []jwe.EncryptOption{jwe.WithContentEncryption(jwa.A128GCM())}
					if location == "protected" {
						opts = append(opts, jwe.WithKey(alg, key), jwe.WithProtectedHeaders(h))
					} else {
						opts = append(opts, jwe.WithKey(alg, key, jwe.WithPerRecipientHeaders(h)))
					}
					_, err := jwe.Encrypt(payload, opts...)
					require.ErrorContains(t, err, "psk_id")
				}
				require.False(t, called)
			})
		}
	}

	encrypted, err := jwe.Encrypt(payload, jwe.WithKey(alg, priv.PublicKey()),
		jwe.WithContentEncryption(jwa.A128GCM()), jwe.WithJSON())
	require.NoError(t, err)
	for _, location := range []string{"protected", "unprotected", "header"} {
		for _, value := range []string{"", "AQ"} {
			t.Run(fmt.Sprintf("decrypt/%s/%q", location, value), func(t *testing.T) {
				var msg map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(encrypted, &msg))
				if location == "protected" {
					var encoded string
					require.NoError(t, json.Unmarshal(msg[location], &encoded))
					raw, err := base64.RawURLEncoding.DecodeString(encoded)
					require.NoError(t, err)
					var headers map[string]any
					require.NoError(t, json.Unmarshal(raw, &headers))
					headers[jwe.PSKIDKey] = value
					raw, err = json.Marshal(headers)
					require.NoError(t, err)
					msg[location], err = json.Marshal(base64.RawURLEncoding.EncodeToString(raw))
					require.NoError(t, err)
				} else {
					msg[location], err = json.Marshal(map[string]string{jwe.PSKIDKey: value})
					require.NoError(t, err)
				}
				modified, err := json.Marshal(msg)
				require.NoError(t, err)
				called := false
				custom := jwe.KeyDecryptFunc(func(jwa.KeyEncryptionAlgorithm, []byte, jwe.Recipient, *jwe.Message) ([]byte, error) {
					called = true
					return nil, nil
				})
				for _, key := range []any{priv, custom} {
					_, err := jwe.Decrypt(modified, jwe.WithKey(alg, key))
					require.ErrorContains(t, err, "psk_id")
				}
				require.False(t, called)
			})
		}
	}

	t.Run("decrypt/shared algorithm and recipient psk_id", func(t *testing.T) {
		var msg map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(encrypted, &msg))
		var encoded string
		require.NoError(t, json.Unmarshal(msg["protected"], &encoded))
		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		require.NoError(t, err)
		var headers map[string]any
		require.NoError(t, json.Unmarshal(raw, &headers))
		delete(headers, "alg")
		raw, err = json.Marshal(headers)
		require.NoError(t, err)
		msg["protected"], err = json.Marshal(base64.RawURLEncoding.EncodeToString(raw))
		require.NoError(t, err)
		msg["unprotected"] = json.RawMessage(`{"alg":"HPKE-0-KE"}`)
		msg["header"] = json.RawMessage(`{"psk_id":""}`)
		modified, err := json.Marshal(msg)
		require.NoError(t, err)
		called := false
		custom := jwe.KeyDecryptFunc(func(jwa.KeyEncryptionAlgorithm, []byte, jwe.Recipient, *jwe.Message) ([]byte, error) {
			called = true
			return nil, nil
		})
		_, err = jwe.Decrypt(modified, jwe.WithKey(alg, custom))
		require.ErrorContains(t, err, "psk_id")
		require.False(t, called)
	})

	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(alg, priv))
	require.NoError(t, err)
	require.Equal(t, payload, decrypted)
	compact, err := jwe.Encrypt(payload, jwe.WithKey(alg, priv.PublicKey()),
		jwe.WithContentEncryption(jwa.A128GCM()))
	require.NoError(t, err)
	parts := strings.Split(string(compact), ".")
	require.Len(t, parts, 5)
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var compactHeaders map[string]any
	require.NoError(t, json.Unmarshal(raw, &compactHeaders))
	compactHeaders[jwe.PSKIDKey] = ""
	raw, err = json.Marshal(compactHeaders)
	require.NoError(t, err)
	parts[0] = base64.RawURLEncoding.EncodeToString(raw)
	_, err = jwe.Decrypt([]byte(strings.Join(parts, ".")), jwe.WithKey(alg, priv))
	require.ErrorContains(t, err, "psk_id")

	h := jwe.NewHeaders()
	require.NoError(t, h.Set(jwe.PSKIDKey, []byte{1}))
	key := make([]byte, 16)
	nonHPKE, err := jwe.Encrypt(payload, jwe.WithKey(jwa.DIRECT(), key),
		jwe.WithContentEncryption(jwa.A128GCM()), jwe.WithProtectedHeaders(h))
	require.NoError(t, err)
	decrypted, err = jwe.Decrypt(nonHPKE, jwe.WithKey(jwa.DIRECT(), key))
	require.NoError(t, err)
	require.Equal(t, payload, decrypted)
	_, err = jwe.Decrypt(nonHPKE, jwe.WithKey(alg, priv))
	_, ok := errors.AsType[jwe.AlgorithmMismatchError](err)
	require.True(t, ok, "expected algorithm mismatch: %v", err)
}

type nilEmptyDecoder struct{}

func (nilEmptyDecoder) Decode(src []byte) ([]byte, error) {
	if len(src) == 0 {
		return nil, nil
	}
	return base64.RawURLEncoding.DecodeString(string(src))
}

func TestHPKENilEmptyDecoder(t *testing.T) {
	const child = "JWX_TEST_NIL_EMPTY_DECODER"
	if os.Getenv(child) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHPKENilEmptyDecoder$")
		cmd.Env = append(os.Environ(), child+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	priv := genP256(t)
	encrypted, err := jwe.Encrypt([]byte("test"), jwe.WithKey(jwa.HPKE_0_KE(), priv.PublicKey()),
		jwe.WithContentEncryption(jwa.A128GCM()), jwe.WithJSON())
	require.NoError(t, err)
	var msg map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encrypted, &msg))
	msg["unprotected"] = json.RawMessage(`{"psk_id":""}`)
	modified, err := json.Marshal(msg)
	require.NoError(t, err)
	require.NoError(t, jwx.Settings(jwx.WithBase64Decoder(nilEmptyDecoder{})))
	_, err = jwe.Decrypt(modified, jwe.WithKey(jwa.HPKE_0_KE(), priv))
	require.ErrorContains(t, err, "psk_id")
}

// hpkeAlgKey pairs an HPKE-KE algorithm with a function that generates the
// appropriate key pair (public key for encrypt, private key for decrypt).
type hpkeAlgKey struct {
	alg     jwa.KeyEncryptionAlgorithm
	genPriv func(t *testing.T) *ecdh.PrivateKey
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
