package jwe_test

import (
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
)

func BenchmarkHeaderUnionDecrypt(b *testing.B) {
	key := []byte("0123456789abcdef")
	wrong := []byte("fedcba9876543210")
	for _, tc := range []struct {
		name    string
		options []jwe.EncryptOption
	}{
		{"compact", nil},
		{"flattened", []jwe.EncryptOption{jwe.WithJSON()}},
		{"general", []jwe.EncryptOption{jwe.WithJSON(), jwe.WithKey(jwa.A128KW(), key)}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			options := make([]jwe.EncryptOption, 0, 2+len(tc.options))
			options = append(options, jwe.WithKey(jwa.A128KW(), key), jwe.WithContentEncryption(jwa.A128GCM()))
			options = append(options, tc.options...)
			wire, err := jwe.Encrypt([]byte("payload"), options...)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := jwe.Decrypt(wire, jwe.WithKey(jwa.A128KW(), wrong), jwe.WithKey(jwa.A128KW(), key)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
