package jws_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/stretchr/testify/require"
)

func TestStrictBase64CompactRoundTrip(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	payload := []byte("payload")
	signed, err := jws.Sign(payload, jws.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	got, err := jws.Verify(signed, jws.WithKey(jwa.HS256(), key), jws.WithStrictBase64(true))
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

func TestStrictBase64Fields(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	signed, err := jws.Sign([]byte("payload"), jws.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	parts := strings.Split(string(signed), ".")
	for _, field := range []int{0, 1, 2} {
		for _, suffix := range []string{"=", "\n", "+", "/", "!"} {
			t.Run(fmt.Sprintf("%d_%q", field, suffix), func(t *testing.T) {
				mutated := append([]string(nil), parts...)
				mutated[field] += suffix
				_, err := jws.ParseString(strings.Join(mutated, "."), jws.WithStrictBase64(true))
				require.ErrorIs(t, err, jws.ParseError())
				require.Contains(t, err.Error(), []string{"protected", "payload", "signature"}[field])
			})
		}
	}
	for _, s := range []string{"Zh", "Zg==", "Zg\r\n", "Z"} {
		mutated := append([]string(nil), parts...)
		mutated[1] = s
		_, err := jws.ParseString(strings.Join(mutated, "."), jws.WithStrictBase64(true))
		require.ErrorIs(t, err, jws.ParseError())
	}
	mutated := append([]string(nil), parts...)
	mutated[1] = "Zg=="
	wire := strings.Join(mutated, ".")
	_, err = jws.ParseString(wire, jws.WithStrictBase64(true), jws.WithStrictBase64(false))
	require.NoError(t, err)
	_, err = jws.ParseString(wire, jws.WithStrictBase64(false), jws.WithStrictBase64(true))
	require.Error(t, err)
}

func TestStrictBase64JSONAndDetached(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	payload := []byte("payload")
	signed, err := jws.Sign(payload, jws.WithKey(jwa.HS256(), key), jws.WithJSON())
	require.NoError(t, err)
	got, err := jws.Verify(signed, jws.WithKey(jwa.HS256(), key), jws.WithStrictBase64(true))
	require.NoError(t, err)
	require.Equal(t, payload, got)
	var obj map[string]any
	require.NoError(t, json.Unmarshal(signed, &obj))
	for _, field := range []string{"protected", "payload", "signature"} {
		original := obj[field]
		obj[field] = original.(string) + "\n"
		bad, err := json.Marshal(obj)
		require.NoError(t, err)
		_, err = jws.Parse(bad, jws.WithStrictBase64(true))
		require.ErrorIs(t, err, jws.ParseError())
		require.Contains(t, err.Error(), field)
		obj[field] = original
	}
	detached, err := jws.Sign(nil, jws.WithKey(jwa.HS256(), key), jws.WithDetachedPayload(payload))
	require.NoError(t, err)
	for _, opt := range []jws.VerifyOption{jws.WithDetachedPayload(payload), jws.WithDetachedPayloadReader(bytes.NewReader(payload))} {
		_, err := jws.Verify(detached, jws.WithKey(jwa.HS256(), key), jws.WithStrictBase64(true), opt)
		require.NoError(t, err)
	}
}

func TestStrictBase64GeneralAndRaw(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	payload := []byte("raw+/=\n")
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set("b64", false))
	require.NoError(t, headers.Set("crit", []string{"b64"}))
	for _, format := range []jws.SignOption{jws.WithCompact(), jws.WithJSON()} {
		signed, err := jws.Sign(payload, jws.WithKey(jwa.HS256(), key, jws.WithProtectedHeaders(headers)), format)
		require.NoError(t, err)
		got, err := jws.Verify(signed, jws.WithKey(jwa.HS256(), key), jws.WithStrictBase64(true), jws.WithCritExtension("b64"))
		require.NoError(t, err)
		require.Equal(t, payload, got)
	}
	signed, err := jws.Sign([]byte("hello"), jws.WithKey(jwa.HS256(), key), jws.WithJSON())
	require.NoError(t, err)
	var flattened map[string]any
	require.NoError(t, json.Unmarshal(signed, &flattened))
	sig := map[string]any{"protected": flattened["protected"], "signature": flattened["signature"]}
	general := map[string]any{"payload": flattened["payload"], "signatures": []any{sig, map[string]any{"protected": flattened["protected"], "signature": "Zg=="}}}
	wire, err := json.Marshal(general)
	require.NoError(t, err)
	_, err = jws.Parse(wire, jws.WithStrictBase64(true))
	require.ErrorIs(t, err, jws.ParseError())
	require.Contains(t, err.Error(), "signature #2")
	_, err = jws.Parse(wire, jws.WithStrictBase64(true), jws.WithMaxSignatures(1))
	require.ErrorContains(t, err, "too many signatures")
}

func TestStrictBase64DetachedRejectsBeforeReading(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	payload := []byte("payload")
	signed, err := jws.Sign(nil, jws.WithKey(jwa.HS256(), key), jws.WithDetachedPayload(payload))
	require.NoError(t, err)
	reader := bytes.NewReader(payload)
	_, err = jws.Verify(append(signed, '='), jws.WithKey(jwa.HS256(), key), jws.WithStrictBase64(true), jws.WithDetachedPayloadReader(reader))
	require.ErrorIs(t, err, jws.VerifyError())
	require.ErrorIs(t, err, jws.ParseError())
	require.Equal(t, len(payload), reader.Len())
}

type rejectingDecoder struct{}

func (rejectingDecoder) Decode([]byte) ([]byte, error) {
	return nil, errors.New("custom decoder called")
}

func TestStrictBase64CustomDecoder(t *testing.T) {
	if os.Getenv("JWX_STRICT_DECODER_CHILD") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStrictBase64CustomDecoder$")
		cmd.Env = append(os.Environ(), "JWX_STRICT_DECODER_CHILD=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	key := []byte("01234567890123456789012345678901")
	signed, err := jws.Sign([]byte("payload"), jws.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	require.NoError(t, jwx.Settings(jwx.WithBase64Decoder(rejectingDecoder{})))
	_, err = jws.Parse(signed, jws.WithStrictBase64(true))
	require.NoError(t, err)
	_, err = jws.Parse(signed)
	require.ErrorContains(t, err, "custom decoder called")
	_, err = jws.Parse(signed, jws.WithStrictBase64(false))
	require.ErrorContains(t, err, "custom decoder called")
}
