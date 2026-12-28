package jwt_test

import (
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"
)

func TestStrictBase64JWSOption(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	signed, err := jws.Sign([]byte(`{"sub":"alice"}`), jws.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	strict := jwt.WithVerifyOption(jws.WithStrictBase64(true))
	_, err = jwt.Parse(signed, jwt.WithKey(jwa.HS256(), key), strict)
	require.NoError(t, err)
	_, err = jwt.ParseInsecure(signed, strict)
	require.NoError(t, err)
	parts := strings.Split(string(signed), ".")
	parts[2] = parts[2][:2] + "\n" + parts[2][2:]
	lineBreak := []byte(strings.Join(parts, "."))
	_, err = jwt.Parse(lineBreak, jwt.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	_, err = jwt.Parse(lineBreak, jwt.WithKey(jwa.HS256(), key), strict)
	require.ErrorIs(t, err, jws.ParseError())
	parts = strings.Split(string(signed), ".")
	parts[2] += "="
	bad := []byte(strings.Join(parts, "."))
	_, err = jwt.Parse(bad, jwt.WithKey(jwa.HS256(), key), strict)
	require.Error(t, err)
	_, err = jwt.ParseInsecure(bad, strict)
	require.Error(t, err)
	_, err = jwt.Parse(bad, jwt.WithVerify(false), strict)
	require.Error(t, err)
	_, err = jwt.ParseInsecure(bad, jwt.WithVerifyOption(jws.WithStrictBase64(false)))
	require.NoError(t, err)
	_, err = jwt.ParseInsecure(signed, jwt.WithVerifyOption(jws.WithStrictECDSA(true)))
	require.Error(t, err)
	_, err = jwt.ParseInsecure(signed, jwt.WithVerifyOption(nil))
	require.Error(t, err)
}

func TestStrictBase64NestedAndJSON(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	strict := jwt.WithVerifyOption(jws.WithStrictBase64(true))
	inner, err := jws.Sign([]byte(`{"sub":"alice"}`), jws.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	outer, err := jws.Sign(inner, jws.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	_, err = jwt.ParseInsecure(outer, strict)
	require.NoError(t, err)
	pieces := strings.Split(string(inner), ".")
	pieces[2] += "="
	badInner := []byte(strings.Join(pieces, "."))
	outer, err = jws.Sign(badInner, jws.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	_, err = jwt.ParseInsecure(outer, strict)
	require.Error(t, err)
	_, err = jwt.Parse(outer, jwt.WithKey(jwa.HS256(), key), strict)
	require.ErrorIs(t, err, jws.ParseError())
	jsonJWS, err := jws.Sign([]byte(`{"sub":"alice"}`), jws.WithKey(jwa.HS256(), key), jws.WithJSON())
	require.NoError(t, err)
	_, err = jwt.Parse(jsonJWS, jwt.WithKey(jwa.HS256(), key), strict, jwt.WithVerifyOption(jws.WithJSON()))
	require.NoError(t, err)
}
