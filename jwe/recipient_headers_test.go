package jwe_test

import (
	"bytes"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

// TestPerRecipientHeadersIsolation checks that Encrypt never writes to the
// Headers the caller passed to WithPerRecipientHeaders.
func TestPerRecipientHeadersIsolation(t *testing.T) {
	key, err := jwk.Import[jwk.SymmetricKey]([]byte(`0123456789abcdef`))
	require.NoError(t, err, `jwk.Import should succeed`)

	caller := jwe.NewHeaders()
	require.NoError(t, caller.Set(jwe.KeyIDKey, "user-kid"))

	// Two back-to-back encrypts so any pool reuse of the recipient
	// would re-touch caller on the second pass.
	for range 2 {
		_, err := jwe.Encrypt([]byte(`hello`),
			jwe.WithKey(jwa.A128KW(), key, jwe.WithPerRecipientHeaders(caller)),
			jwe.WithContentEncryption(jwa.A128CBC_HS256()),
		)
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		kid, ok := caller.KeyID()
		require.True(t, ok, `caller.KeyID should still be set after Encrypt`)
		require.Equal(t, "user-kid", kid, `caller.KeyID must not be mutated by Encrypt`)

		alg, ok := caller.Algorithm()
		require.False(t, ok, `caller.Algorithm should not have been written by Encrypt (got %q)`, alg)
	}
}

// TestReusedPerRecipientHeadersOption encrypts more than once with the same
// WithKey option. Every call must see the headers given to
// WithPerRecipientHeaders, and no call may write to headers another call uses.
func TestReusedPerRecipientHeadersOption(t *testing.T) {
	const kid = "recipient-a"
	payload := []byte(`hello`)
	key := []byte(`0123456789abcdef`)
	otherKey := []byte(`fedcba9876543210`)

	newOption := func(t *testing.T, alg jwa.KeyEncryptionAlgorithm, key any) jwe.EncryptDecryptOption {
		t.Helper()
		hdr := jwe.NewHeaders()
		require.NoError(t, hdr.Set(jwe.KeyIDKey, kid))
		return jwe.WithKey(alg, key, jwe.WithPerRecipientHeaders(hdr))
	}

	// requireKIDs checks the "kid" of each recipient. An empty string means
	// the recipient must not have one.
	requireKIDs := func(t *testing.T, encrypted []byte, want ...string) {
		t.Helper()
		msg, err := jwe.Parse(encrypted)
		require.NoError(t, err)
		recipients := msg.Recipients()
		require.Len(t, recipients, len(want))
		for i, r := range recipients {
			got, _ := r.Headers().KeyID()
			if len(want) == 1 {
				// compact and flattened JSON move the value to the protected header
				got, _ = msg.ProtectedHeaders().KeyID()
			}
			require.Equal(t, want[i], got, `"kid" of recipient %d`, i)
		}
	}

	encrypter := jwe.KeyEncryptFunc{
		Alg: jwa.A128KW(),
		Encrypt: func(cek []byte) ([]byte, error) {
			return bytes.Clone(cek), nil
		},
	}

	testcases := []struct {
		name    string
		key     any
		options []jwe.EncryptOption
		want    []string
	}{
		{name: "compact", key: key, want: []string{kid}},
		{name: "flattened JSON", key: key, options: []jwe.EncryptOption{jwe.WithJSON()}, want: []string{kid}},
		{
			name:    "multiple recipients",
			key:     key,
			options: []jwe.EncryptOption{jwe.WithJSON(), jwe.WithKey(jwa.A128KW(), otherKey)},
			want:    []string{kid, ""},
		},
		{name: "custom KeyEncrypter", key: encrypter, want: []string{kid}},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			options := append([]jwe.EncryptOption{newOption(t, jwa.A128KW(), tc.key)}, tc.options...)
			for range 3 {
				encrypted, err := jwe.Encrypt(payload, options...)
				require.NoError(t, err)
				requireKIDs(t, encrypted, tc.want...)
			}
		})
	}

	t.Run("recipients do not share headers", func(t *testing.T) {
		// AES-GCM key wrapping stores a per-recipient "iv" and "tag", so two
		// recipients writing to one header object breaks the first of them.
		reused := newOption(t, jwa.A128GCMKW(), key)
		_, err := jwe.Encrypt(payload, reused)
		require.NoError(t, err)

		for range 3 {
			encrypted, err := jwe.Encrypt(payload, jwe.WithJSON(), jwe.WithKey(jwa.A128GCMKW(), otherKey), reused)
			require.NoError(t, err)
			requireKIDs(t, encrypted, "", kid)

			for _, k := range [][]byte{otherKey, key} {
				decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.A128GCMKW(), k))
				require.NoError(t, err)
				require.Equal(t, payload, decrypted)
			}
		}
	})

	t.Run("concurrent use", func(t *testing.T) {
		const workers = 8
		const iterations = 50
		reused := newOption(t, jwa.A128GCMKW(), key)

		errs := make(chan error, workers)
		for range workers {
			go func() {
				errs <- func() error {
					for range iterations {
						encrypted, err := jwe.Encrypt(payload, reused)
						if err != nil {
							return err
						}
						if _, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.A128GCMKW(), key)); err != nil {
							return err
						}
					}
					return nil
				}()
			}()
		}
		for range workers {
			require.NoError(t, <-errs)
		}
	})
}
