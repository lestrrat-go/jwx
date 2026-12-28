package jwt_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/lestrrat-go/jwx/v3/internal/jwxtest"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"
)

// signJWTWithCrit builds a JWT compact serialization whose JWS protected
// header contains the supplied extras (typically a "crit" list). Used to
// exercise the jwt-layer verifyJWS single-key short-circuit that previously
// routed through jws.VerifyCompactFast and silently bypassed RFC 7515
// §4.1.11 crit checks.
func signJWTWithCrit(t *testing.T, key any, hdrExtras map[string]any) []byte {
	t.Helper()

	tok, err := jwt.NewBuilder().
		Issuer("https://example.com").
		Subject("crit-test").
		Build()
	require.NoError(t, err, `jwt.NewBuilder should succeed`)

	payload, err := json.Marshal(tok)
	require.NoError(t, err, `json.Marshal(tok) should succeed`)

	hdrs := jws.NewHeaders()
	for k, v := range hdrExtras {
		require.NoError(t, hdrs.Set(k, v), `jws.Headers.Set(%q)`, k)
	}

	signed, err := jws.Sign(payload, jws.WithKey(jwa.HS256(), key, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err, `jws.Sign should succeed`)
	return signed
}

// TestParse_CritRejected_FastPath covers the canonical jwt.Parse call
// shape (single WithKey) which takes the verifyJWS single-key short-circuit
// and routes to jws.VerifyCompactFast. RFC 7515 §4.1.11 requires rejection
// of any unrecognized critical extension, and jwt.Parse must not be laxer
// than jws.Verify.
func TestParse_CritRejected_FastPath(t *testing.T) {
	key, err := jwxtest.GenerateSymmetricJwk()
	require.NoError(t, err, `jwxtest.GenerateSymmetricJwk should succeed`)

	signed := signJWTWithCrit(t, key, map[string]any{
		"x-evil":        "pwned",
		jws.CriticalKey: []string{"x-evil"},
	})

	_, err = jwt.Parse(signed, jwt.WithKey(jwa.HS256(), key))
	require.Error(t, err, `jwt.Parse must reject unknown crit extension on the fast path`)
	require.ErrorContains(t, err, `x-evil`)
}

// TestParse_NoCrit_FastPathUnchanged is a regression sanity check: an
// ordinary HS256 token without "crit" continues to parse successfully.
func TestParse_NoCrit_FastPathUnchanged(t *testing.T) {
	key, err := jwxtest.GenerateSymmetricJwk()
	require.NoError(t, err, `jwxtest.GenerateSymmetricJwk should succeed`)

	tok, err := jwt.NewBuilder().Issuer("https://example.com").Build()
	require.NoError(t, err)

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), key))
	require.NoError(t, err, `jwt.Sign should succeed`)

	got, err := jwt.Parse(signed, jwt.WithKey(jwa.HS256(), key))
	require.NoError(t, err, `jwt.Parse without crit must still succeed on the fast path`)
	require.True(t, jwt.Equal(tok, got), `parsed token equals original`)
}

// TestParse_EmptyCritArray verifies that "crit":[] is rejected via the
// fall-through to jws.Verify, inheriting validateCritical's empty-list rule.
func TestParse_EmptyCritArray(t *testing.T) {
	key, err := jwxtest.GenerateSymmetricJwk()
	require.NoError(t, err, `jwxtest.GenerateSymmetricJwk should succeed`)

	signed := signJWTWithCrit(t, key, map[string]any{
		jws.CriticalKey: []string{},
	})

	_, err = jwt.Parse(signed, jwt.WithKey(jwa.HS256(), key))
	require.Error(t, err, `jwt.Parse must reject empty crit array`)
	require.ErrorContains(t, err, `must not be empty`)
}

// TestParse_CritWithStandardName verifies that "crit":["alg"] is rejected
// via the fall-through, inheriting validateCritical's standard-name rule.
func TestParse_CritWithStandardName(t *testing.T) {
	key, err := jwxtest.GenerateSymmetricJwk()
	require.NoError(t, err, `jwxtest.GenerateSymmetricJwk should succeed`)

	signed := signJWTWithCrit(t, key, map[string]any{
		jws.CriticalKey: []string{"alg"},
	})

	_, err = jwt.Parse(signed, jwt.WithKey(jwa.HS256(), key))
	require.Error(t, err, `jwt.Parse must reject standard header name in crit`)
	require.ErrorContains(t, err, `standard header parameter`)
}

// TestParse_CritAllKeySources verifies that the "crit" rules do not depend on
// how the verification key is supplied.
func TestParse_CritAllKeySources(t *testing.T) {
	key, err := jwxtest.GenerateSymmetricJwk()
	require.NoError(t, err, `jwxtest.GenerateSymmetricJwk should succeed`)
	require.NoError(t, key.Set(jwk.KeyIDKey, "k1"))
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.HS256()))

	set := jwk.NewSet()
	require.NoError(t, set.AddKey(key))

	provider := jws.KeyProviderFunc(func(_ context.Context, sink jws.KeySink, _ *jws.Signature, _ *jws.Message) error {
		sink.Key(jwa.HS256(), key)
		return nil
	})

	sources := []struct {
		name    string
		options []jwt.ParseOption
	}{
		{name: "single key", options: []jwt.ParseOption{jwt.WithKey(jwa.HS256(), key)}},
		{name: "single key with context", options: []jwt.ParseOption{jwt.WithKey(jwa.HS256(), key), jwt.WithContext(t.Context())}},
		{name: "key set", options: []jwt.ParseOption{jwt.WithKeySet(set)}},
		{name: "key provider", options: []jwt.ParseOption{jwt.WithKeyProvider(provider)}},
	}

	unknown := signJWTWithCrit(t, key, map[string]any{
		"x-ext":         "value",
		jws.CriticalKey: []string{"x-ext"},
	})

	for _, source := range sources {
		t.Run(source.name, func(t *testing.T) {
			_, err := jwt.Parse(unknown, source.options...)
			require.ErrorContains(t, err, `x-ext`, `undeclared extension must be rejected`)

			declared := append(slices.Clone(source.options), jwt.WithVerifyOption(jws.WithCritExtension("x-ext")))
			_, err = jwt.Parse(unknown, declared...)
			require.NoError(t, err, `declared extension must be accepted`)

			disabled := append(slices.Clone(source.options), jwt.WithVerifyOption(jws.WithCritValidation(false)))
			_, err = jwt.Parse(unknown, disabled...)
			require.NoError(t, err, `disabling validation must restore the previous behavior`)
		})
	}

	t.Run("nil verify option", func(t *testing.T) {
		_, err := jwt.Parse(unknown, jwt.WithKeySet(set), jwt.WithVerifyOption(nil))
		require.ErrorContains(t, err, `non-nil`)
	})
}
