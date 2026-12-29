package jwx_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	stdbase64 "encoding/base64"
	stdjson "encoding/json"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/lestrrat-go/jwx/v4"
	"github.com/lestrrat-go/jwx/v4/internal/jose"
	"github.com/lestrrat-go/jwx/v4/internal/json"
	"github.com/lestrrat-go/jwx/v4/internal/jwxtest"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	ourecdsa "github.com/lestrrat-go/jwx/v4/jwk/ecdsa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"
)

func TestShowBuildInfo(t *testing.T) {
	t.Logf("Running tests using JSON backend => %s\n", json.Engine())
	t.Logf("Available elliptic curves:")
	for _, alg := range ourecdsa.Algorithms() {
		t.Logf("  %s", alg)
	}
}

// DO NOT MAKE THIS TEST PARALLEL. This test uses features with global side effects.
func TestUseNumber(t *testing.T) {
	const src = `{"iss":"github.com/lestrrat-go/jwx","bignum":9223372036854775807,"nested":{"num":42},"list":[1,2,3]}`

	t.Run("Default (float64)", func(t *testing.T) {
		tok, err := jwt.Parse([]byte(src), jwt.WithVerify(false))
		require.NoError(t, err, `jwt.Parse should succeed`)

		_, err = jwt.Get[float64](tok, "bignum")
		require.NoError(t, err, `jwt.Get[float64] should succeed`)
	})
	t.Run("UseNumber (json.Number)", func(t *testing.T) {
		jwx.Settings(jwx.WithUseNumber(true))
		defer jwx.Settings(jwx.WithUseNumber(false))

		tok, err := jwt.Parse([]byte(src), jwt.WithVerify(false))
		require.NoError(t, err, `jwt.Parse should succeed`)

		num, err := jwt.Get[stdjson.Number](tok, "bignum")
		require.NoError(t, err, `jwt.Get[json.Number] should succeed`)
		require.Equal(t, "9223372036854775807", num.String(), `number string should be exact`)

		i64, err := num.Int64()
		require.NoError(t, err, `Int64() should succeed`)
		require.Equal(t, int64(9223372036854775807), i64, `Int64 value should be exact`)
	})
	t.Run("UseNumber Get[float64] fails", func(t *testing.T) {
		jwx.Settings(jwx.WithUseNumber(true))
		defer jwx.Settings(jwx.WithUseNumber(false))

		tok, err := jwt.Parse([]byte(src), jwt.WithVerify(false))
		require.NoError(t, err, `jwt.Parse should succeed`)

		// When UseNumber is on, values are json.Number, not float64.
		// jwt.Get[float64] should fail, jwt.Get[json.Number] should succeed.
		_, err = jwt.Get[float64](tok, "bignum")
		require.Error(t, err, `jwt.Get[float64] should fail with UseNumber`)

		num, err := jwt.Get[stdjson.Number](tok, "bignum")
		require.NoError(t, err, `jwt.Get[json.Number] should succeed`)
		require.Equal(t, "9223372036854775807", num.String())
	})
	t.Run("UseNumber nested object", func(t *testing.T) {
		jwx.Settings(jwx.WithUseNumber(true))
		defer jwx.Settings(jwx.WithUseNumber(false))

		tok, err := jwt.Parse([]byte(src), jwt.WithVerify(false))
		require.NoError(t, err, `jwt.Parse should succeed`)

		m, err := jwt.Get[map[string]any](tok, "nested")
		require.NoError(t, err, `jwt.Get[map[string]any] should succeed`)
		num, ok := m["num"].(stdjson.Number)
		require.True(t, ok, `nested.num should be json.Number, got %T`, m["num"])
		require.Equal(t, "42", num.String())
	})
	t.Run("UseNumber array", func(t *testing.T) {
		jwx.Settings(jwx.WithUseNumber(true))
		defer jwx.Settings(jwx.WithUseNumber(false))

		tok, err := jwt.Parse([]byte(src), jwt.WithVerify(false))
		require.NoError(t, err, `jwt.Parse should succeed`)

		list, err := jwt.Get[[]any](tok, "list")
		require.NoError(t, err, `jwt.Get[[]any] should succeed`)
		require.Len(t, list, 3)
		for i, expected := range []string{"1", "2", "3"} {
			num, ok := list[i].(stdjson.Number)
			require.True(t, ok, `list[%d] should be json.Number, got %T`, i, list[i])
			require.Equal(t, expected, num.String())
		}
	})
	t.Run("JWK private fields", func(t *testing.T) {
		jwx.Settings(jwx.WithUseNumber(true))
		defer jwx.Settings(jwx.WithUseNumber(false))

		const jwkSrc = `{"kty":"oct","k":"c2VjcmV0","x-custom-num":12345}`
		key, err := jwk.ParseKey([]byte(jwkSrc))
		require.NoError(t, err, `jwk.ParseKey should succeed`)

		num, err := jwk.Get[stdjson.Number](key, "x-custom-num")
		require.NoError(t, err, `jwk.Get[json.Number] should succeed`)
		require.Equal(t, "12345", num.String())
	})
	t.Run("PBES2 roundtrip with UseNumber", func(t *testing.T) {
		jwx.Settings(jwx.WithUseNumber(true))
		defer jwx.Settings(jwx.WithUseNumber(false))

		key, err := jwk.Import[jwk.Key]([]byte("secure-key"))
		require.NoError(t, err, `jwk.Import should succeed`)

		encrypted, err := jwe.Encrypt(
			[]byte("test-payload"),
			jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
		)
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		_, err = jwe.Decrypt(encrypted, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.NoError(t, err, `jwe.Decrypt should succeed`)
	})
}

type countingBase64Encoder struct {
	calls atomic.Int64
}

func (c *countingBase64Encoder) Encode(dst, src []byte) {
	c.calls.Add(1)
	stdbase64.RawURLEncoding.Encode(dst, src)
}

func (c *countingBase64Encoder) EncodedLen(n int) int {
	return stdbase64.RawURLEncoding.EncodedLen(n)
}

func (c *countingBase64Encoder) EncodeToString(src []byte) string {
	c.calls.Add(1)
	return stdbase64.RawURLEncoding.EncodeToString(src)
}

func (c *countingBase64Encoder) AppendEncode(dst, src []byte) []byte {
	c.calls.Add(1)
	return stdbase64.RawURLEncoding.AppendEncode(dst, src)
}

type countingBase64Decoder struct {
	calls atomic.Int64
}

func (c *countingBase64Decoder) Decode(src []byte) ([]byte, error) {
	c.calls.Add(1)
	dst := make([]byte, stdbase64.RawURLEncoding.DecodedLen(len(src)))
	n, err := stdbase64.RawURLEncoding.Decode(dst, src)
	if err != nil {
		return nil, err
	}
	return dst[:n], nil
}

// DO NOT MAKE THIS TEST PARALLEL. This test uses features with global side effects.
func TestBase64Settings(t *testing.T) {
	key, err := jwxtest.GenerateRsaKey()
	require.NoError(t, err, `jwxtest.GenerateRsaKey should succeed`)

	t.Run("WithBase64Encoder routes through Settings", func(t *testing.T) {
		enc := &countingBase64Encoder{}
		jwx.Settings(jwx.WithBase64Encoder(enc))
		t.Cleanup(func() {
			jwx.Settings(jwx.WithBase64Encoder(stdbase64.RawURLEncoding))
		})

		_, err := jws.Sign([]byte("Lorem ipsum"), jws.WithKey(jwa.RS256(), key))
		require.NoError(t, err, `jws.Sign should succeed`)
		require.Greater(t, enc.calls.Load(), int64(0), `custom encoder should be invoked`)
	})

	t.Run("WithBase64Decoder routes through Settings", func(t *testing.T) {
		signed, err := jws.Sign([]byte("Lorem ipsum"), jws.WithKey(jwa.RS256(), key))
		require.NoError(t, err, `jws.Sign should succeed`)

		dec := &countingBase64Decoder{}
		jwx.Settings(jwx.WithBase64Decoder(dec))
		t.Cleanup(func() {
			// Restore the default decoder by installing a fresh detect-variant
			// decoder. There is no exported sentinel for "default", but the
			// base64.RawURLEncoding suffices for the remainder of the test run
			// because every jwx payload is RawURL-encoded.
			jwx.Settings(jwx.WithBase64Decoder(rawURLDecoder{}))
		})

		_, err = jws.Verify(signed, jws.WithKey(jwa.RS256(), key.PublicKey))
		require.NoError(t, err, `jws.Verify should succeed`)
		require.Greater(t, dec.calls.Load(), int64(0), `custom decoder should be invoked`)
	})

	t.Run("nil encoder returns error and applies no changes", func(t *testing.T) {
		require.Error(t, jwx.Settings(jwx.WithBase64Encoder(nil)),
			`nil encoder should be rejected`)
	})

	t.Run("nil decoder returns error and applies no changes", func(t *testing.T) {
		require.Error(t, jwx.Settings(jwx.WithBase64Decoder(nil)),
			`nil decoder should be rejected`)
	})
}

type rawURLDecoder struct{}

func (rawURLDecoder) Decode(src []byte) ([]byte, error) {
	dst := make([]byte, stdbase64.RawURLEncoding.DecodedLen(len(src)))
	n, err := stdbase64.RawURLEncoding.Decode(dst, src)
	if err != nil {
		return nil, err
	}
	return dst[:n], nil
}

// Test compatibility against `jose` tool
func TestJoseCompatibility(t *testing.T) {
	if testing.Short() {
		t.Logf("Skipped during short tests")
		return
	}

	if !jose.Available() {
		t.Logf("`jose` binary not available, skipping tests")
		return
	}

	t.Run("jwk", func(t *testing.T) {
		testcases := []struct {
			Name      string
			Raw       any
			Template  string
			VerifyKey func(context.Context, *testing.T, jwk.Key)
		}{
			{
				Name:     "RSA Private Key (256)",
				Raw:      rsa.PrivateKey{},
				Template: `{"alg": "RS256"}`,
			},
			{
				Name:     "RSA Private Key (384)",
				Raw:      rsa.PrivateKey{},
				Template: `{"alg": "RS384"}`,
			},
			{
				Name:     "RSA Private Key (512)",
				Raw:      rsa.PrivateKey{},
				Template: `{"alg": "RS512"}`,
			},
			{
				Name:     "RSA Private Key with Private Parameters",
				Raw:      rsa.PrivateKey{},
				Template: `{"alg": "RS256", "x-jwx": 1234}`,
				VerifyKey: func(_ context.Context, t *testing.T, key jwk.Key) {
					fieldV, ok := key.Field(`x-jwx`)
					require.True(t, ok, `key.Field should succeed`)
					v, ok := fieldV.(float64)
					require.True(t, ok, `value should be float64`)
					require.Equal(t, float64(1234), v, `private parameters should match`)
				},
			},
		}

		for _, tc := range testcases {
			t.Run(tc.Name, func(t *testing.T) {
				ctx := t.Context()

				keyfile, cleanup, err := jose.GenerateJwk(ctx, t, tc.Template)
				require.NoError(t, err, `jose.GenerateJwk should succeed`)
				defer cleanup()

				webkey, err := jwxtest.ParseJwkFile(ctx, keyfile)
				require.NoError(t, err, `ParseJwkFile should succeed`)

				if vk := tc.VerifyKey; vk != nil {
					vk(ctx, t, webkey)
				}

				rawV, err := jwk.Export[any](webkey)
				require.NoError(t, err, `jwk.Export should succeed`)
				_ = rawV
			})
		}
	})
	t.Run("jwe", func(t *testing.T) {
		// For some reason "jose" does not come with RSA-OAEP on some platforms.
		// In order to avoid doing this in an ad-hoc way, we're just going to
		// ask our jose package for the algorithms that it supports, and generate
		// the list dynamically
		ctx := t.Context()
		set, err := jose.Algorithms(ctx, t)
		require.NoError(t, err)

		var tests []interopTest

		for _, keyenc := range []jwa.KeyEncryptionAlgorithm{jwa.RSA1_5(), jwa.RSA_OAEP(), jwa.RSA_OAEP_256(), jwa.RSA_OAEP_384(), jwa.RSA_OAEP_512()} {
			if !set.Has(keyenc.String()) {
				t.Logf("jose does not support key encryption algorithm %q: skipping", keyenc)
				continue
			}
			for _, contentenc := range []jwa.ContentEncryptionAlgorithm{jwa.A128GCM(), jwa.A128CBC_HS256(), jwa.A256CBC_HS512()} {
				tests = append(tests, interopTest{keyenc, contentenc})
			}
		}

		for _, keyenc := range []jwa.KeyEncryptionAlgorithm{jwa.ECDH_ES(), jwa.ECDH_ES_A128KW(), jwa.A128KW(), jwa.A128GCMKW(), jwa.A256KW(), jwa.A256GCMKW(), jwa.PBES2_HS256_A128KW(), jwa.DIRECT()} {
			if !set.Has(keyenc.String()) {
				t.Logf("jose does not support key encryption algorithm %q: skipping", keyenc)
				continue
			}
			for _, contentenc := range []jwa.ContentEncryptionAlgorithm{jwa.A128GCM(), jwa.A128CBC_HS256()} {
				tests = append(tests, interopTest{keyenc, contentenc})
			}
		}

		for _, keyenc := range []jwa.KeyEncryptionAlgorithm{jwa.ECDH_ES(), jwa.ECDH_ES_A256KW(), jwa.A256KW(), jwa.A256GCMKW(), jwa.PBES2_HS512_A256KW(), jwa.DIRECT()} {
			if !set.Has(keyenc.String()) {
				t.Logf("jose does not support key encryption algorithm %q: skipping", keyenc)
				continue
			}
			for _, contentenc := range []jwa.ContentEncryptionAlgorithm{jwa.A256GCM(), jwa.A256CBC_HS512()} {
				tests = append(tests, interopTest{keyenc, contentenc})
			}
		}

		for _, keyenc := range []jwa.KeyEncryptionAlgorithm{jwa.PBES2_HS384_A192KW()} {
			if !set.Has(keyenc.String()) {
				t.Logf("jose does not support key encryption algorithm %q: skipping", keyenc)
				continue
			}
			for _, contentenc := range []jwa.ContentEncryptionAlgorithm{jwa.A192GCM(), jwa.A192CBC_HS384()} {
				tests = append(tests, interopTest{keyenc, contentenc})
			}
		}

		for _, test := range tests {
			t.Run(fmt.Sprintf("%s-%s", test.alg, test.enc), func(t *testing.T) {
				ctx := t.Context()
				joseInteropTest(ctx, test, t)
			})
		}
	})
	t.Run("jws", func(t *testing.T) {
		tests := []jwa.SignatureAlgorithm{
			jwa.ES256(),
			//jwa.ES256K,
			jwa.ES384(),
			jwa.ES512(),
			//jwa.EdDSA,
			jwa.HS256(),
			jwa.HS384(),
			jwa.HS512(),
			jwa.PS256(),
			jwa.PS384(),
			jwa.PS512(),
			jwa.RS256(),
			jwa.RS384(),
			jwa.RS512(),
		}
		for _, test := range tests {
			t.Run(test.String(), func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()
				joseJwsInteropTest(ctx, test, t)
			})
		}
	})
}

type interopTest struct {
	alg jwa.KeyEncryptionAlgorithm
	enc jwa.ContentEncryptionAlgorithm
}

func joseInteropTest(ctx context.Context, spec interopTest, t *testing.T) {
	t.Helper()

	expected := []byte("Lorem ipsum")

	// let jose generate a key file
	alg := spec.alg.String()
	if spec.alg == jwa.DIRECT() {
		alg = spec.enc.String()
	}
	joseJwkFile, joseJwkCleanup, err := jose.GenerateJwk(ctx, t, fmt.Sprintf(`{"alg": "%s"}`, alg))
	require.NoError(t, err, `jose.GenerateJwk should succeed`)
	defer joseJwkCleanup()

	// Load the JWK generated by jose
	jwxJwk, err := jwxtest.ParseJwkFile(ctx, joseJwkFile)
	require.NoError(t, err, `jwxtest.ParseJwkFile should succeed`)

	t.Run("Parse JWK via jwx", func(t *testing.T) {
		rawkey, err := jwk.Export[any](jwxJwk)
		require.NoError(t, err, `jwk.Export should succeed`)
		switch spec.alg {
		case jwa.RSA1_5(), jwa.RSA_OAEP(), jwa.RSA_OAEP_256(), jwa.RSA_OAEP_384(), jwa.RSA_OAEP_512():
			_, ok := rawkey.(*rsa.PrivateKey)
			require.True(t, ok, `exported key should be *rsa.PrivateKey`)
		case jwa.ECDH_ES(), jwa.ECDH_ES_A128KW(), jwa.ECDH_ES_A192KW(), jwa.ECDH_ES_A256KW():
			_, ok := rawkey.(*ecdsa.PrivateKey)
			require.True(t, ok, `exported key should be *ecdsa.PrivateKey`)
		default:
			_, ok := rawkey.([]byte)
			require.True(t, ok, `exported key should be []byte`)
		}
	})
	t.Run("Encrypt with jose, Decrypt with jwx", func(t *testing.T) {
		// let jose encrypt payload using the key file
		joseCryptFile, joseCryptCleanup, err := jose.EncryptJwe(ctx, t, expected, spec.alg.String(), joseJwkFile, spec.enc.String(), true)
		require.NoError(t, err, `jose.EncryptJwe should succeed`)
		defer joseCryptCleanup()

		jwxtest.DumpFile(t, joseCryptFile)

		// let jwx decrypt the jose crypted file
		payload, err := jwxtest.DecryptJweFile(ctx, joseCryptFile, spec.alg, joseJwkFile)
		require.NoError(t, err, `decryptFile.DecryptJwe should succeed`)
		require.Equal(t, expected, payload, `decrypted payloads should match`)
	})
	t.Run("Encrypt with jwx, Decrypt with jose", func(t *testing.T) {
		jwxCryptFile, jwxCryptCleanup, err := jwxtest.EncryptJweFile(ctx, t.TempDir(), expected, spec.alg, joseJwkFile, spec.enc, jwa.NoCompress())
		require.NoError(t, err, `jwxtest.EncryptJweFile should succeed`)
		defer jwxCryptCleanup()

		payload, err := jose.DecryptJwe(ctx, t, jwxCryptFile, joseJwkFile)
		require.NoError(t, err, `jose.DecryptJwe should succeed`)
		require.Equal(t, expected, payload, `decrypted payloads should match`)
	})
}

func joseJwsInteropTest(ctx context.Context, alg jwa.SignatureAlgorithm, t *testing.T) {
	t.Helper()

	expected := []byte(`{"foo":"bar"}`)

	joseJwkFile, joseJwkCleanup, err := jose.GenerateJwk(ctx, t, fmt.Sprintf(`{"alg": "%s"}`, alg))
	require.NoError(t, err, `jose.GenerateJwk should succeed`)
	defer joseJwkCleanup()

	// Load the JWK generated by jose
	_, err = jwxtest.ParseJwkFile(ctx, joseJwkFile)
	require.NoError(t, err, `jwxtest.ParseJwkFile should succeed`)
	t.Run("Sign with jose, Verify with jwx", func(t *testing.T) {
		// let jose encrypt payload using the key file
		joseCryptFile, joseCryptCleanup, err := jose.SignJws(ctx, t, expected, joseJwkFile, true)
		require.NoError(t, err, `jose.SignJws should succeed`)
		defer joseCryptCleanup()

		jwxtest.DumpFile(t, joseCryptFile)

		// let jwx decrypt the jose crypted file
		payload, err := jwxtest.VerifyJwsFile(ctx, joseCryptFile, alg, joseJwkFile)
		require.NoError(t, err, `jwxtest.VerifyJwsFile should succeed`)
		require.Equal(t, expected, payload, `decrypted payloads should match`)
	})
	t.Run("Sign with jwx, Verify with jose", func(t *testing.T) {
		jwxCryptFile, jwxCryptCleanup, err := jwxtest.SignJwsFile(ctx, t.TempDir(), expected, alg, joseJwkFile)
		require.NoError(t, err, `jwxtest.SignJwsFile should succeed`)
		defer jwxCryptCleanup()

		payload, err := jose.VerifyJws(ctx, t, jwxCryptFile, joseJwkFile)
		require.NoError(t, err, `jose.VerifyJws should succeed`)
		require.Equal(t, expected, payload, `decrypted payloads should match`)
	})
}

func TestGHIssue230(t *testing.T) {
	t.Parallel()
	if !jose.Available() {
		t.SkipNow()
	}

	data := "eyJhbGciOiJFQ0RILUVTIiwiY2xldmlzIjp7InBpbiI6InRhbmciLCJ0YW5nIjp7ImFkdiI6eyJrZXlzIjpbeyJhbGciOiJFQ01SIiwiY3J2IjoiUC01MjEiLCJrZXlfb3BzIjpbImRlcml2ZUtleSJdLCJrdHkiOiJFQyIsIngiOiJBZm5tR2xHRTFHRUZ5NEpUT2tGWmo5ZEhEUmdpVE5IeFBST3hpZDZLdm0xVGRFQkZ3bElsSVB6TG5lTjlnb3h6OUVGYmJLM3BoN0tWZS05aVF4MmxhOVNFIiwieSI6IkFmZGFaTVYzVzk1NE14elQxeXF3MWVaRU9xTFFZZnBXSGczMlJvekhyQjBEYmoxWWV3OVFvTDg1M2Y2aUw2REIyRC1nbEcxSFFsb3czdGRNdFhjN1pSY0IifSx7ImFsZyI6IkVTNTEyIiwiY3J2IjoiUC01MjEiLCJrZXlfb3BzIjpbInZlcmlmeSJdLCJrdHkiOiJFQyIsIngiOiJBR0drcXRPZzZqel9pZnhmVnVWQ01CalVySFhCTGtfS2hIb3lKRkU5NmJucTZKZVVHNFNMZnRrZ2FIYk5WT0U4Q3Mwd0JqR0ZkSWxDbnBmak94RGJfbFBoIiwieSI6IkFLU0laT0JYY1Jfa3RkWjZ6T3F3TGI5SEJzai0yYmRMUmw5dFZVbnVlV2N3aXg5X3NiekliSWx0SE9YUGhBTW9yaUlYMWVyNzc4Unh6Vkg5d0FtaUhGa1kifV19LCJ1cmwiOiJodHRwOi8vbG9jYWxob3N0OjM5NDIxIn19LCJlbmMiOiJBMjU2R0NNIiwiZXBrIjp7ImNydiI6IlAtNTIxIiwia3R5IjoiRUMiLCJ4IjoiQUJMUm9sQWotZFdVdzZLSjg2T3J6d1F6RjlGT09URFZBZnNWNkh0OU0zREhyQ045Q0N6dVJ1b3cwbWp6M3BjZnVCaFpYREpfN0dkdzE0LXdneV9fTFNrYyIsInkiOiJBT3NRMzlKZmFQVGhjc2FZTjhSMVBHXzIwYXZxRU1NRl9fM2RHQmI3c1BqNmktNEJORDVMdkZ3cVpJT1l4SS1kVWlvNzkyOWY1YnE0eEdJY0lGWWtlbllxIn0sImtpZCI6ImhlZmVpNzVqMkp4Sko3REZnSDAxUWlOVmlGayJ9..GH3-8v7wfxEsRnki.wns--EIYTRjM3Tb0HyA.EGn2Gq7PnSVvPaMN0oRi5A"

	compactMsg, err := jwe.ParseString(data)
	require.NoError(t, err, `jwe.ParseString should succeed`)

	formatted, err := jose.FmtJwe(context.TODO(), t, []byte(data))
	require.NoError(t, err, `jose.FmtJwe should succeed`)

	jsonMsg, err := jwe.Parse(formatted)
	require.NoError(t, err, `jwe.Parse should succeed`)
	require.Equal(t, compactMsg, jsonMsg, `messages should match`)
}

func TestGuessFormat(t *testing.T) {
	testcases := []struct {
		Name     string
		Expected jwx.FormatKind
		Source   []byte
	}{
		{
			Name:     "Raw String",
			Expected: jwx.InvalidFormat,
			Source:   []byte(`Hello, World`),
		},
		{
			Name:     "Random JSON Object",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"random": "JSON"}`),
		},
		{
			Name:     "Random JSON Array",
			Expected: jwx.InvalidFormat,
			Source:   []byte(`["random", "JSON"]`),
		},
		{
			Name:     "Random Broken JSON",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"aud": "foo", "x-customg": "extra semicolon after this string", }`),
		},
		{
			Name:     "JWS",
			Expected: jwx.JWS,
			// from  https://tools.ietf.org/html/rfc7515#appendix-A.1
			Source: []byte(`eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`),
		},
		{
			Name:     "JWE",
			Expected: jwx.JWE,
			Source:   []byte(`eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg.48V1_ALb6US04U3b.5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvSkQ`),
		},
		{
			Name:     "JWK",
			Expected: jwx.JWK,
			Source:   []byte(`{"kty":"OKP","crv":"X25519","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}`),
		},
		{
			Name:     "JWKS",
			Expected: jwx.JWKS,
			Source:   []byte(`{"keys":[{"kty":"OKP","crv":"X25519","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}]}`),
		},
		{
			Name:     "JWS (JSON)",
			Expected: jwx.JWS,
			Source:   []byte(`{"signatures": [], "payload": ""}`),
		},
		{
			Name:     "JWS (flattened JSON)",
			Expected: jwx.JWS,
			Source:   []byte(`{"payload":"aGVsbG8","protected":"eyJhbGciOiJIUzI1NiJ9","signature":"abc"}`),
		},
		{
			Name:     "JWS (flattened JSON, detached payload)",
			Expected: jwx.JWS,
			Source:   []byte(`{"protected":"eyJhbGciOiJIUzI1NiJ9","signature":"abc"}`),
		},
		{
			Name:     "claims with signature and header",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"signature":"John Doe","header":"Quarterly report"}`),
		},
		{
			Name:     "claims with signature and payload",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"signature":"John Doe","payload":"order #42"}`),
		},
		{
			Name:     "claims with signature and protected string",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"signature":"John Doe","protected":"yes"}`),
		},
		{
			Name:     "claims with signature and protected boolean",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"signature":"John Doe","protected":true}`),
		},
		{
			Name:     "claims with mixed case member names",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"Signature":"John Doe","Header":"Quarterly report"}`),
		},
		{
			Name:     "protected that is not a base64url JSON object",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"signature":"abc","protected":"aGVsbG8"}`),
		},
		{
			Name:     "null signature",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"signature":null,"header":null}`),
		},
		{
			Name:     "signature that is not a string",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"signature":{},"protected":"eyJhbGciOiJIUzI1NiJ9"}`),
		},
		{
			Name:     "signature with unprotected header only",
			Expected: jwx.UnknownFormat,
			Source:   []byte(`{"signature":"abc","header":{"alg":"HS256"}}`),
		},
		{
			Name:     "JWT",
			Expected: jwx.JWT,
			Source:   []byte(`{"aud":"github.com/lestrrat-go/jwx/v4"}`),
		},
	}

	for _, tc := range testcases {
		t.Run(tc.Name, func(t *testing.T) {
			got := jwx.GuessFormat(tc.Source)
			require.Equal(t, got, tc.Expected, `value of jwx.GuessFormat should match (%s != %s)`, got, tc.Expected)
		})
	}
}

func TestFormat(t *testing.T) {
	testcases := []struct {
		Value    jwx.FormatKind
		Expected string
		Error    bool
	}{
		{
			Value:    jwx.UnknownFormat,
			Expected: "UnknownFormat",
		},
		{
			Value:    jwx.JWE,
			Expected: "JWE",
		},
		{
			Value:    jwx.JWS,
			Expected: "JWS",
		},
		{
			Value:    jwx.JWK,
			Expected: "JWK",
		},
		{
			Value:    jwx.JWKS,
			Expected: "JWKS",
		},
		{
			Value:    jwx.JWT,
			Expected: "JWT",
		},
		{
			Value:    jwx.FormatKind(9999999),
			Expected: "FormatKind(9999999)",
		},
	}
	for _, tc := range testcases {
		t.Run(tc.Expected, func(t *testing.T) {
			require.Equal(t, tc.Expected, tc.Value.String(), `stringification should match`)
		})
	}
}

func TestGH996(t *testing.T) {
	ecdsaKey, err := jwxtest.GenerateEcdsaKey(jwa.P256())
	require.NoError(t, err, `jwxtest.GenerateEcdsaKey should succeed`)

	rsaKey, err := jwxtest.GenerateRsaKey()
	require.NoError(t, err, `jwxtest.GenerateRsaKey should succeed`)

	okpKey, err := jwxtest.GenerateEd25519Key()
	require.NoError(t, err, `jwxtest.GenerateEd25519Key should succeed`)

	symmetricKey := []byte(`abracadabra`)

	testcases := []struct {
		Name                    string
		Algorithm               jwa.SignatureAlgorithm
		ValidSigningKeys        []any
		InvalidSigningKeys      []any
		ValidVerificationKeys   []any
		InvalidVerificationKeys []any
	}{
		{
			Name:                    `ECDSA`,
			Algorithm:               jwa.ES256(),
			ValidSigningKeys:        []any{ecdsaKey},
			InvalidSigningKeys:      []any{rsaKey, okpKey, symmetricKey},
			ValidVerificationKeys:   []any{ecdsaKey.PublicKey},
			InvalidVerificationKeys: []any{rsaKey.PublicKey, okpKey.Public(), symmetricKey},
		},
		{
			Name:                    `RSA`,
			Algorithm:               jwa.RS256(),
			ValidSigningKeys:        []any{rsaKey},
			InvalidSigningKeys:      []any{ecdsaKey, okpKey, symmetricKey},
			ValidVerificationKeys:   []any{rsaKey.PublicKey},
			InvalidVerificationKeys: []any{ecdsaKey.PublicKey, okpKey.Public(), symmetricKey},
		},
		{
			Name:                    `OKP`,
			Algorithm:               jwa.EdDSA(),
			ValidSigningKeys:        []any{okpKey},
			InvalidSigningKeys:      []any{ecdsaKey, rsaKey, symmetricKey},
			ValidVerificationKeys:   []any{okpKey.Public()},
			InvalidVerificationKeys: []any{ecdsaKey.PublicKey, rsaKey.PublicKey, symmetricKey},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.Name, func(t *testing.T) {
			for _, valid := range tc.ValidSigningKeys {
				t.Run(fmt.Sprintf("Sign Valid(%T)", valid), func(t *testing.T) {
					_, err := jws.Sign([]byte("Lorem Ipsum"), jws.WithKey(tc.Algorithm, valid))
					require.NoError(t, err, `signing with %T should succeed`, valid)
				})
			}

			for _, invalid := range tc.InvalidSigningKeys {
				t.Run(fmt.Sprintf("Sign Invalid(%T)", invalid), func(t *testing.T) {
					_, err := jws.Sign([]byte("Lorem Ipsum"), jws.WithKey(tc.Algorithm, invalid))
					require.Error(t, err, `signing with %T should fail`, invalid)
				})
			}

			signed, err := jws.Sign([]byte("Lorem Ipsum"), jws.WithKey(tc.Algorithm, tc.ValidSigningKeys[0]))
			require.NoError(t, err, `jws.Sign with valid key should succeed`)

			for _, valid := range tc.ValidVerificationKeys {
				t.Run(fmt.Sprintf("Verify Valid(%T)", valid), func(t *testing.T) {
					_, err := jws.Verify(signed, jws.WithKey(tc.Algorithm, valid))
					require.NoError(t, err, `verifying with %T should succeed`, valid)
				})
			}

			for _, invalid := range tc.InvalidVerificationKeys {
				t.Run(fmt.Sprintf("Verify Invalid(%T)", invalid), func(t *testing.T) {
					_, err := jws.Verify(signed, jws.WithKey(tc.Algorithm, invalid))
					require.Error(t, err, `verifying with %T should fail`, invalid)
				})
			}
		})
	}
}

func TestGH1140(t *testing.T) {
	// Original test verified that PBES2 works regardless of UseNumber setting.
	// In v4, UseNumber is removed, but the test still validates PBES2 roundtrip.
	key, err := jwk.Import[jwk.Key]([]byte("secure-key"))
	require.NoError(t, err, `jwk.Import should succeed`)

	var encrypted []byte
	encrypted, err = jwe.Encrypt(
		[]byte("test-encryption-payload"),
		jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	_, err = jwe.Decrypt(encrypted, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
	require.NoError(t, err, `jwe.Decrypt should succeed`)
}

func TestGH1434(t *testing.T) {
	if testing.Short() {
		t.Logf("Skipped during short tests")
		return
	}

	if !jose.Available() {
		t.Logf("`jose` binary not available, skipping tests")
		return
	}

	ctx := t.Context()

	// Check if jose supports ECDH-ES algorithm
	set, err := jose.Algorithms(ctx, t)
	require.NoError(t, err)
	if !set.Has("ECDH-ES") {
		t.Logf("jose does not support ECDH-ES algorithm: skipping")
		return
	}

	expected := []byte("Hello, World! This tests ECDH-ES interoperability.")

	// Test with different elliptic curves and their corresponding ECDH-ES+KW algorithms
	curves := []struct {
		name      string
		crv       string
		ecdhCurve ecdh.Curve
		keyAlg    jwa.KeyEncryptionAlgorithm
	}{
		{"P256", "P-256", ecdh.P256(), jwa.ECDH_ES_A128KW()},
		{"P384", "P-384", ecdh.P384(), jwa.ECDH_ES_A192KW()},
		{"P521", "P-521", ecdh.P521(), jwa.ECDH_ES_A256KW()},
	}

	for _, curve := range curves {
		t.Run(curve.name, func(t *testing.T) {
			// Check if jose supports this key encryption algorithm
			if !set.Has(curve.keyAlg.String()) {
				t.Logf("jose does not support %s algorithm: skipping", curve.keyAlg.String())
				return
			}

			// Generate an ECDH private key directly
			ecdhPrivKey, err := curve.ecdhCurve.GenerateKey(rand.Reader)
			require.NoError(t, err, `ECDH key generation should succeed`)

			// Create a JWK from the ECDH private key
			jwxJwk, err := jwk.Import[jwk.Key](ecdhPrivKey)
			require.NoError(t, err, `jwk.Import should succeed`)

			// Write the JWK to a temporary file for jose to use
			jwkBytes, err := json.Marshal(jwxJwk)
			require.NoError(t, err, `jwk JSON marshaling should succeed`)

			joseJwkFile, joseJwkCleanup, err := jwxtest.WriteFile(t.TempDir(), "ecdh-key-*.jwk", bytes.NewReader(jwkBytes))
			require.NoError(t, err, `writing JWK file should succeed`)
			defer joseJwkCleanup()

			t.Run("Parse ECDH JWK via jwx", func(t *testing.T) {
				// Test exporting the key
				rawKeyV, err := jwk.Export[*ecdh.PrivateKey](jwxJwk)
				require.NoError(t, err, `jwk.Export should succeed`)
				_ = rawKeyV
			})

			t.Run("Encrypt with jose using ECDH key, Decrypt with jwx", func(t *testing.T) {
				// let jose encrypt payload using ECDH-ES with key wrapping
				joseCryptFile, joseCryptCleanup, err := jose.EncryptJwe(ctx, t, expected, curve.keyAlg.String(), joseJwkFile, jwa.A256GCM().String(), true)
				require.NoError(t, err, `jose.EncryptJwe should succeed`)
				defer joseCryptCleanup()

				jwxtest.DumpFile(t, joseCryptFile)

				// let jwx decrypt using the ECDH key (which internally should convert to ECDSA if needed)
				encryptedData, err := jwxtest.ReadFile(joseCryptFile)
				require.NoError(t, err, `reading encrypted file should succeed`)

				payload, err := jwe.Decrypt(encryptedData, jwe.WithKey(curve.keyAlg, ecdhPrivKey))
				require.NoError(t, err, `jwe.Decrypt with ECDH key should succeed`)
				require.Equal(t, expected, payload, `decrypted payloads should match`)
			})

			t.Run("Encrypt with jwx using ECDH key, Decrypt with jose", func(t *testing.T) {
				// Encrypt using jwx with the ECDH key directly
				encrypted, err := jwe.Encrypt(expected, jwe.WithKey(curve.keyAlg, ecdhPrivKey.PublicKey()), jwe.WithContentEncryption(jwa.A256GCM()))
				require.NoError(t, err, `jwe.Encrypt with ECDH key should succeed`)

				// Write encrypted data to file for jose
				jwxCryptFile, jwxCryptCleanup, err := jwxtest.WriteFile(t.TempDir(), "jwx-encrypted-*.jwe", bytes.NewReader(encrypted))
				require.NoError(t, err, `writing encrypted file should succeed`)
				defer jwxCryptCleanup()

				payload, err := jose.DecryptJwe(ctx, t, jwxCryptFile, joseJwkFile)
				require.NoError(t, err, `jose.DecryptJwe should succeed`)
				require.Equal(t, expected, payload, `decrypted payloads should match`)
			})
		})
	}
}
