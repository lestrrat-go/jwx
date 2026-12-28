package base64

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecode(t *testing.T) {
	testcases := []struct {
		Name     string
		Encoding *base64.Encoding
	}{
		{
			Name:     "base64.RawURLEncoding",
			Encoding: base64.RawURLEncoding,
		},
		{
			Name:     "base64.URLEncoding",
			Encoding: base64.URLEncoding,
		},
		{
			Name:     "base64.RawStdEncoding",
			Encoding: base64.RawStdEncoding,
		},
		{
			Name:     "base64.StdEncoding",
			Encoding: base64.StdEncoding,
		},
	}

	var payload = []byte("Hello, World")
	for _, tc := range testcases {
		t.Run(tc.Name, func(t *testing.T) {
			dst := make([]byte, tc.Encoding.EncodedLen(len(payload)))
			tc.Encoding.Encode(dst, payload)

			decoded, err := Decode(dst)
			require.NoError(t, err, `Decode should succeed`)
			require.Equal(t, payload, decoded, `decoded content should match`)
		})
	}
}

func TestDecodeStrictLegacy(t *testing.T) {
	for _, input := range []string{"", "Zg", "Zh", "Z\r\ng", "Zm9v!", "Zg==", "+/8"} {
		t.Run(input, func(t *testing.T) {
			src := []byte(input)
			want := make([]byte, DecodedStrictLen(len(src)))
			wantN, wantErr := base64.RawURLEncoding.Decode(want, src)

			for _, mode := range [][]Canonical{nil, {false}} {
				dst := make([]byte, len(want))
				n, err := DecodeStrict(dst, src, mode...)
				require.Equal(t, wantErr, err)
				require.Equal(t, wantN, n)
				require.Equal(t, want, dst)
			}
		})
	}
}

func TestDecodeCanonical(t *testing.T) {
	for _, input := range []string{"", "Zg", "-_8"} {
		t.Run(input, func(t *testing.T) {
			want, err := base64.RawURLEncoding.DecodeString(input)
			require.NoError(t, err)
			got, err := Decode([]byte(input), true)
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}

	for _, input := range []string{"Zh", "Zg==", "+/8", "Z", "!"} {
		t.Run(input, func(t *testing.T) {
			got, err := Decode([]byte(input), true)
			var corrupt base64.CorruptInputError
			require.ErrorAs(t, err, &corrupt)
			require.Nil(t, got)
		})
	}

	for _, input := range []string{"Zm9v\rZg", "Zm9v\nZg"} {
		t.Run(input, func(t *testing.T) {
			dst := []byte("keep!")
			n, err := DecodeStrict(dst, []byte(input), true)
			require.ErrorContains(t, err, "base64url contains a line break")
			require.Zero(t, n)
			require.Equal(t, []byte("keep!"), dst)
		})
	}
}
