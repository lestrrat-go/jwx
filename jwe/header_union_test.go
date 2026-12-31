package jwe_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwe/jwebb"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

func TestHeaderUnionProducerConsumer(t *testing.T) {
	key := []byte("0123456789abcdef")
	cek := []byte("abcdefghijklmnop")
	protected := base64.URLEncoding.EncodeToString([]byte(`{  "enc" : "A128GCM" }`))
	wrapped, err := jwebb.KeyEncryptAESKW(cek, "A128KW", key)
	require.NoError(t, err)
	block, err := aes.NewCipher(cek)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	iv := make([]byte, gcm.NonceSize())
	_, err = rand.Read(iv)
	require.NoError(t, err)
	sealed := gcm.Seal(nil, iv, []byte("payload"), []byte(protected))
	ciphertext, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	enc := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{
		"protected":     protected,
		"unprotected":   map[string]any{"alg": "A128KW", "kid": "key-1"},
		"encrypted_key": enc(wrapped.Bytes()), "iv": enc(iv),
		"ciphertext": enc(ciphertext), "tag": enc(tag),
	})
	require.NoError(t, err)
	jwkKey, err := jwk.Import[jwk.Key](key)
	require.NoError(t, err)
	require.NoError(t, jwkKey.Set(jwk.KeyIDKey, "key-1"))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(jwkKey))
	var selected any
	var recipient jwe.Recipient
	var msg jwe.Message
	plaintext, err := jwe.Decrypt(wire, jwe.WithKeySet(set, jwe.WithInferAlgorithmFromKey(true)), jwe.WithKeyUsed(&selected),
		jwe.WithMessage(&msg), jwe.WithDecryptedRecipient(&recipient))
	require.NoError(t, err)
	require.Equal(t, "payload", string(plaintext))
	require.Same(t, jwkKey, selected)
	alg, ok := msg.UnprotectedHeaders().Algorithm()
	require.True(t, ok)
	require.Equal(t, jwa.A128KW(), alg)
	_, ok = msg.ProtectedHeaders().Algorithm()
	require.False(t, ok)
	_, ok = recipient.Headers().Algorithm()
	require.False(t, ok)

	t.Run("custom callbacks see original locations", func(t *testing.T) {
		var providerCalled, decrypterCalled bool
		decrypter := jwe.KeyDecryptFunc(func(alg jwa.KeyEncryptionAlgorithm, encryptedKey []byte, recipient jwe.Recipient, message *jwe.Message) ([]byte, error) {
			decrypterCalled = true
			_, present := recipient.Headers().Algorithm()
			require.False(t, present)
			sharedAlg, present := message.UnprotectedHeaders().Algorithm()
			require.True(t, present)
			require.Equal(t, jwa.A128KW(), sharedAlg)
			return jwebb.KeyDecryptAESKW(nil, encryptedKey, alg.String(), key)
		})
		provider := jwe.KeyProviderFunc(func(_ context.Context, sink jwe.KeySink, recipient jwe.Recipient, message *jwe.Message) error {
			providerCalled = true
			_, present := recipient.Headers().Algorithm()
			require.False(t, present)
			_, present = message.ProtectedHeaders().ContentEncryption()
			require.True(t, present)
			sink.Key(jwa.A128KW(), decrypter)
			return nil
		})
		plain, err := jwe.Decrypt(wire, jwe.WithKeyProvider(provider))
		require.NoError(t, err)
		require.Equal(t, "payload", string(plain))
		require.True(t, providerCalled)
		require.True(t, decrypterCalled)
	})

	t.Run("key algorithm must match the resolved header", func(t *testing.T) {
		otherKey, err := jwk.Import[jwk.Key](key)
		require.NoError(t, err)
		require.NoError(t, otherKey.Set(jwk.KeyIDKey, "key-1"))
		require.NoError(t, otherKey.Set(jwk.AlgorithmKey, jwa.A256KW()))
		otherSet := jwk.NewSet()
		require.NoError(t, otherSet.AddKey(otherKey))
		_, err = jwe.Decrypt(wire, jwe.WithKeySet(otherSet))
		require.ErrorIs(t, err, jwe.AlgorithmMismatchError{})
	})

	t.Run("duplicate names fail before providers", func(t *testing.T) {
		var obj map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &obj))
		obj["header"] = json.RawMessage(`{"alg":"A128KW"}`)
		duplicate, err := json.Marshal(obj)
		require.NoError(t, err)
		called := false
		provider := jwe.KeyProviderFunc(func(_ context.Context, _ jwe.KeySink, _ jwe.Recipient, _ *jwe.Message) error {
			called = true
			return nil
		})
		_, err = jwe.Decrypt(duplicate, jwe.WithKeyProvider(provider))
		require.Error(t, err)
		require.False(t, called)
	})

	t.Run("protected and shared duplicate names fail", func(t *testing.T) {
		var obj map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &obj))
		obj["unprotected"] = json.RawMessage(`{"alg":"A128KW","kid":"key-1","enc":"A128GCM"}`)
		duplicate, err := json.Marshal(obj)
		require.NoError(t, err)
		_, err = jwe.Decrypt(duplicate, jwe.WithKeySet(set, jwe.WithInferAlgorithmFromKey(true)))
		require.Error(t, err)
	})

	t.Run("a valid sibling can decrypt", func(t *testing.T) {
		var obj map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &obj))
		encryptedKey := obj["encrypted_key"]
		delete(obj, "encrypted_key")
		recipients, err := json.Marshal([]map[string]json.RawMessage{
			{"header": json.RawMessage(`{"alg":"A128KW"}`), "encrypted_key": encryptedKey},
			{"encrypted_key": encryptedKey},
		})
		require.NoError(t, err)
		obj["recipients"] = recipients
		general, err := json.Marshal(obj)
		require.NoError(t, err)
		plain, err := jwe.Decrypt(general, jwe.WithKeySet(set, jwe.WithInferAlgorithmFromKey(true)))
		require.NoError(t, err)
		require.Equal(t, "payload", string(plain))
	})

	t.Run("older duplicate output is rejected", func(t *testing.T) {
		original, err := jwe.Encrypt([]byte("payload"), jwe.WithKey(jwa.A128KW(), key),
			jwe.WithContentEncryption(jwa.A128GCM()), jwe.WithJSON())
		require.NoError(t, err)
		var obj map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(original, &obj))
		obj["header"] = json.RawMessage(`{"alg":"A128KW"}`)
		previousOutput, err := json.Marshal(obj)
		require.NoError(t, err)
		_, err = jwe.Parse(previousOutput)
		require.NoError(t, err)
		_, err = jwe.Decrypt(previousOutput, jwe.WithKey(jwa.A128KW(), key))
		require.Error(t, err)
	})

	t.Run("escaped matching names are duplicates", func(t *testing.T) {
		var obj map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &obj))
		obj["header"] = json.RawMessage(`{"\u0061lg":"A128KW"}`)
		duplicate, err := json.Marshal(obj)
		require.NoError(t, err)
		_, err = jwe.Decrypt(duplicate, jwe.WithKeySet(set, jwe.WithInferAlgorithmFromKey(true)))
		require.Error(t, err)
	})

	t.Run("recipient content algorithms must agree", func(t *testing.T) {
		var obj map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &obj))
		delete(obj, "protected")
		encryptedKey := obj["encrypted_key"]
		delete(obj, "encrypted_key")
		recipients, err := json.Marshal([]map[string]json.RawMessage{
			{"header": json.RawMessage(`{"enc":"A128GCM"}`), "encrypted_key": encryptedKey},
			{"header": json.RawMessage(`{"enc":"A256GCM"}`), "encrypted_key": encryptedKey},
		})
		require.NoError(t, err)
		obj["recipients"] = recipients
		general, err := json.Marshal(obj)
		require.NoError(t, err)
		called := false
		provider := jwe.KeyProviderFunc(func(_ context.Context, _ jwe.KeySink, _ jwe.Recipient, _ *jwe.Message) error {
			called = true
			return nil
		})
		_, err = jwe.Decrypt(general, jwe.WithKeyProvider(provider))
		require.Error(t, err)
		require.False(t, called)
	})

	t.Run("null custom field retains wire presence", func(t *testing.T) {
		var obj map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(wire, &obj))
		obj["unprotected"] = json.RawMessage(`{"alg":"A128KW","kid":"key-1","custom":null}`)
		obj["header"] = json.RawMessage(`{"custom":null}`)
		duplicate, err := json.Marshal(obj)
		require.NoError(t, err)
		_, err = jwe.Parse(duplicate)
		require.NoError(t, err)
		_, err = jwe.Decrypt(duplicate, jwe.WithKeySet(set, jwe.WithInferAlgorithmFromKey(true)))
		require.Error(t, err)
	})
}

func TestHeaderUnionCompactToJSON(t *testing.T) {
	key := []byte("0123456789abcdef")
	wire, err := jwe.Encrypt([]byte("payload"), jwe.WithKey(jwa.A128KW(), key), jwe.WithContentEncryption(jwa.A128GCM()))
	require.NoError(t, err)
	msg, err := jwe.Parse(wire)
	require.NoError(t, err)
	jsonWire, err := json.Marshal(msg)
	require.NoError(t, err)
	plain, err := jwe.Decrypt(jsonWire, jwe.WithKey(jwa.A128KW(), key))
	require.NoError(t, err)
	require.Equal(t, "payload", string(plain))
	second := jwe.NewRecipient()
	require.NoError(t, second.SetEncryptedKey(msg.Recipients()[0].EncryptedKey()))
	require.NoError(t, msg.Set(jwe.RecipientsKey, []jwe.Recipient{msg.Recipients()[0], second}))
	general, err := json.Marshal(msg)
	require.NoError(t, err)
	plain, err = jwe.Decrypt(general, jwe.WithKey(jwa.A128KW(), key))
	require.NoError(t, err)
	require.Equal(t, "payload", string(plain))
	require.NoError(t, msg.Recipients()[0].Headers().Set("changed", "value"))
	_, err = json.Marshal(msg)
	require.Error(t, err)
}

func TestHeaderUnionCallbackCannotChangeRouting(t *testing.T) {
	key := []byte("0123456789abcdef")
	wire, err := jwe.Encrypt([]byte("payload"), jwe.WithKey(jwa.A128KW(), key),
		jwe.WithContentEncryption(jwa.A128GCM()), jwe.WithCompress(jwa.Deflate()))
	require.NoError(t, err)
	provider := jwe.KeyProviderFunc(func(_ context.Context, sink jwe.KeySink, _ jwe.Recipient, message *jwe.Message) error {
		require.NoError(t, message.ProtectedHeaders().Remove(jwe.AlgorithmKey))
		require.NoError(t, message.ProtectedHeaders().Remove(jwe.CompressionKey))
		sink.Key(jwa.A128KW(), key)
		return nil
	})
	plain, err := jwe.Decrypt(wire, jwe.WithKeyProvider(provider))
	require.NoError(t, err)
	require.Equal(t, "payload", string(plain))
}

func TestHeaderUnionCallbackCannotChangeSiblingRouting(t *testing.T) {
	key := []byte("0123456789abcdef")
	wire, err := jwe.Encrypt([]byte("payload"), jwe.WithKey(jwa.A128KW(), key), jwe.WithKey(jwa.A128KW(), key),
		jwe.WithContentEncryption(jwa.A128GCM()), jwe.WithJSON())
	require.NoError(t, err)
	var calls int
	provider := jwe.KeyProviderFunc(func(_ context.Context, sink jwe.KeySink, _ jwe.Recipient, message *jwe.Message) error {
		calls++
		if calls == 1 {
			require.NoError(t, message.Recipients()[1].Headers().Set(jwe.AlgorithmKey, jwa.A256KW()))
			return errors.New("skip first recipient")
		}
		sink.Key(jwa.A128KW(), key)
		return nil
	})
	plain, err := jwe.Decrypt(wire, jwe.WithKeyProvider(provider))
	require.NoError(t, err)
	require.Equal(t, "payload", string(plain))
	require.Equal(t, 2, calls)
}

func TestHeaderUnionSyntheticNestedObject(t *testing.T) {
	key := []byte("0123456789abcdef")
	headers := jwe.NewHeaders()
	require.NoError(t, headers.Set("object", map[string]any{"a": 1, "b": 2, "c": map[string]any{"d": 3, "e": 4}}))
	wire, err := jwe.Encrypt([]byte("payload"), jwe.WithKey(jwa.A128KW(), key),
		jwe.WithContentEncryption(jwa.A128GCM()), jwe.WithProtectedHeaders(headers))
	require.NoError(t, err)
	msg, err := jwe.Parse(wire)
	require.NoError(t, err)
	for range 30 {
		_, err := json.Marshal(msg)
		require.NoError(t, err)
	}
}

func TestHeaderUnionRejectsDuplicateProducerOutput(t *testing.T) {
	key := []byte("0123456789abcdef")
	headers := jwe.NewHeaders()
	require.NoError(t, headers.Set(jwe.AlgorithmKey, jwa.A128KW()))
	_, err := jwe.Encrypt([]byte("payload"), jwe.WithKey(jwa.A128KW(), key),
		jwe.WithKey(jwa.A128KW(), key), jwe.WithProtectedHeaders(headers),
		jwe.WithContentEncryption(jwa.A128GCM()), jwe.WithJSON())
	require.Error(t, err)
}

func TestHeaderUnionParameterLocations(t *testing.T) {
	key := []byte("0123456789abcdef")
	cek := []byte("abcdefghijklmnop")
	jwkKey, err := jwk.Import[jwk.Key](key)
	require.NoError(t, err)
	require.NoError(t, jwkKey.Set(jwk.KeyIDKey, "key-1"))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(jwkKey))
	for _, tc := range []struct {
		name           string
		alg, enc, kid  int
		emptyProtected bool
	}{
		{"protected algorithm", 0, 1, 2, false},
		{"recipient algorithm", 2, 0, 0, false},
		{"omitted protected", 1, 2, 1, false},
		{"encoded empty protected", 1, 2, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := [3]map[string]string{make(map[string]string), make(map[string]string), make(map[string]string)}
			headers[tc.alg]["alg"] = "A128KW"
			headers[tc.enc]["enc"] = "A128GCM"
			headers[tc.kid]["kid"] = "key-1"
			obj := make(map[string]any)
			var protected string
			if len(headers[0]) > 0 || tc.emptyProtected {
				raw, err := json.Marshal(headers[0])
				require.NoError(t, err)
				protected = base64.RawURLEncoding.EncodeToString(raw)
				obj["protected"] = protected
			}
			if len(headers[1]) > 0 {
				obj["unprotected"] = headers[1]
			}
			if len(headers[2]) > 0 {
				obj["header"] = headers[2]
			}
			wrapped, err := jwebb.KeyEncryptAESKW(cek, "A128KW", key)
			require.NoError(t, err)
			block, err := aes.NewCipher(cek)
			require.NoError(t, err)
			gcm, err := cipher.NewGCM(block)
			require.NoError(t, err)
			iv := make([]byte, gcm.NonceSize())
			_, err = rand.Read(iv)
			require.NoError(t, err)
			sealed := gcm.Seal(nil, iv, []byte("payload"), []byte(protected))
			enc := base64.RawURLEncoding.EncodeToString
			obj["encrypted_key"] = enc(wrapped.Bytes())
			obj["iv"] = enc(iv)
			obj["ciphertext"] = enc(sealed[:len(sealed)-gcm.Overhead()])
			obj["tag"] = enc(sealed[len(sealed)-gcm.Overhead():])
			wire, err := json.Marshal(obj)
			require.NoError(t, err)
			plain, err := jwe.Decrypt(wire, jwe.WithKeySet(set, jwe.WithInferAlgorithmFromKey(true)))
			require.NoError(t, err)
			require.Equal(t, "payload", string(plain))
		})
	}
}
