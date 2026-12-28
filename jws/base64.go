package jws

import (
	"bytes"
	stdbase64 "encoding/base64"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/internal/base64"
)

func decodeJWSBase64(src []byte, strict bool) ([]byte, error) {
	if !strict {
		return base64.Decode(src)
	}
	if bytes.ContainsAny(src, "\r\n") {
		return nil, fmt.Errorf("base64url contains a line break")
	}
	return stdbase64.RawURLEncoding.Strict().DecodeString(string(src))
}
