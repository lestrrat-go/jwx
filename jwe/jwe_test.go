package jwe_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/internal/json"
	"github.com/lestrrat-go/jwx/v4/internal/jwxtest"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

const (
	examplePayload = `The true sign of intelligence is not knowledge but imagination.`
)

var rsaPrivKey rsa.PrivateKey

func init() {
	var jwkstr = []byte(`
     {"kty":"RSA",
      "n":"oahUIoWw0K0usKNuOR6H4wkf4oBUXHTxRvgb48E-BVvxkeDNjbC4he8rUWcJoZmds2h7M70imEVhRU5djINXtqllXI4DFqcI1DgjT9LewND8MW2Krf3Spsk_ZkoFnilakGygTwpZ3uesH-PFABNIUYpOiN15dsQRkgr0vEhxN92i2asbOenSZeyaxziK72UwxrrKoExv6kc5twXTq4h-QChLOln0_mtUZwfsRaMStPs6mS6XrgxnxbWhojf663tuEQueGC-FCMfra36C9knDFGzKsNa7LZK2djYgyD3JR_MB_4NUJW_TqOQtwHYbxevoJArm-L5StowjzGy-_bq6Gw",
      "e":"AQAB",
      "d":"kLdtIj6GbDks_ApCSTYQtelcNttlKiOyPzMrXHeI-yk1F7-kpDxY4-WY5NWV5KntaEeXS1j82E375xxhWMHXyvjYecPT9fpwR_M9gV8n9Hrh2anTpTD93Dt62ypW3yDsJzBnTnrYu1iwWRgBKrEYY46qAZIrA2xAwnm2X7uGR1hghkqDp0Vqj3kbSCz1XyfCs6_LehBwtxHIyh8Ripy40p24moOAbgxVw3rxT_vlt3UVe4WO3JkJOzlpUf-KTVI2Ptgm-dARxTEtE-id-4OJr0h-K-VFs3VSndVTIznSxfyrj8ILL6MG_Uv8YAu7VILSB3lOW085-4qE3DzgrTjgyQ",
      "p":"1r52Xk46c-LsfB5P442p7atdPUrxQSy4mti_tZI3Mgf2EuFVbUoDBvaRQ-SWxkbkmoEzL7JXroSBjSrK3YIQgYdMgyAEPTPjXv_hI2_1eTSPVZfzL0lffNn03IXqWF5MDFuoUYE0hzb2vhrlN_rKrbfDIwUbTrjjgieRbwC6Cl0",
      "q":"wLb35x7hmQWZsWJmB_vle87ihgZ19S8lBEROLIsZG4ayZVe9Hi9gDVCOBmUDdaDYVTSNx_8Fyw1YYa9XGrGnDew00J28cRUoeBB_jKI1oma0Orv1T9aXIWxKwd4gvxFImOWr3QRL9KEBRzk2RatUBnmDZJTIAfwTs0g68UZHvtc",
      "dp":"ZK-YwE7diUh0qR1tR7w8WHtolDx3MZ_OTowiFvgfeQ3SiresXjm9gZ5KLhMXvo-uz-KUJWDxS5pFQ_M0evdo1dKiRTjVw_x4NyqyXPM5nULPkcpU827rnpZzAJKpdhWAgqrXGKAECQH0Xt4taznjnd_zVpAmZZq60WPMBMfKcuE",
      "dq":"Dq0gfgJ1DdFGXiLvQEZnuKEN0UUmsJBxkjydc3j4ZYdBiMRAy86x0vHCjywcMlYYg4yoC4YZa9hNVcsjqA3FeiL19rk8g6Qn29Tt0cj8qqyFpz9vNDBUfCAiJVeESOjJDZPYHdHY8v1b-o-Z2X5tvLx-TCekf7oxyeKDUqKWjis",
      "qi":"VIMpMYbPf47dT1w_zDUXfPimsSegnMOA1zTaX7aGk_8urY6R8-ZW1FxU7AlWAyLWybqq6t16VFd7hQd0y6flUK4SlOydB61gwanOsXGOAOv82cHq0E3eL4HrtZkUuKvnPrMnsUUFlfUdybVzxyjz9JF_XyaY14ardLSjf4L_FNY"
     }`)

	privkey, err := jwk.ParseKey(jwkstr)
	if err != nil {
		panic(err)
	}

	rawV, err := jwk.Export[*rsa.PrivateKey](privkey)
	if err != nil {
		panic(err)
	}
	rsaPrivKey = *rawV
}

func TestSanityCheck_JWEExamplePayload(t *testing.T) {
	expected := []byte{
		84, 104, 101, 32, 116, 114, 117, 101, 32, 115, 105, 103, 110, 32,
		111, 102, 32, 105, 110, 116, 101, 108, 108, 105, 103, 101, 110, 99,
		101, 32, 105, 115, 32, 110, 111, 116, 32, 107, 110, 111, 119, 108,
		101, 100, 103, 101, 32, 98, 117, 116, 32, 105, 109, 97, 103, 105,
		110, 97, 116, 105, 111, 110, 46,
	}
	require.Equal(t, expected, []byte(examplePayload), "examplePayload OK")
}

func requireCompactJSONFields(t *testing.T, compact, parsed *jwe.Message) {
	t.Helper()
	protected, err := json.Marshal(compact.ProtectedHeaders())
	require.NoError(t, err)
	parsedProtected, err := json.Marshal(parsed.ProtectedHeaders())
	require.NoError(t, err)
	require.JSONEq(t, string(protected), string(parsedProtected))
	require.Nil(t, compact.UnprotectedHeaders())
	require.Nil(t, parsed.UnprotectedHeaders())
	require.Equal(t, compact.AuthenticatedData(), parsed.AuthenticatedData())
	require.Equal(t, compact.InitializationVector(), parsed.InitializationVector())
	require.Equal(t, compact.CipherText(), parsed.CipherText())
	require.Equal(t, compact.Tag(), parsed.Tag())
	require.Len(t, compact.Recipients(), 1)
	require.Len(t, parsed.Recipients(), 1)
	require.Equal(t, compact.Recipients()[0].EncryptedKey(), parsed.Recipients()[0].EncryptedKey())
	alg, ok := compact.Recipients()[0].Headers().Algorithm()
	require.True(t, ok)
	require.Equal(t, jwa.RSA_OAEP(), alg)
	require.Empty(t, parsed.Recipients()[0].Headers().Keys())
}

func TestParse(t *testing.T) {
	const s = `eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg.48V1_ALb6US04U3b.5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvSkQ`
	t.Run("Compact format", func(t *testing.T) {
		t.Run("Normal", func(t *testing.T) {
			msg, err := jwe.Parse([]byte(s))
			require.NoError(t, err, "Parsing JWE is successful")
			require.Len(t, msg.Recipients(), 1, "There is exactly 1 recipient")
		})

		parts := strings.Split(s, ".")
		t.Run("Missing parts", func(t *testing.T) {
			s2 := strings.Join(parts[:4], ".")
			_, err := jwe.Parse([]byte(s2))
			require.Error(t, err, `should fail to parse compact format with missing parts`)
		})
		t.Run("Invalid header", func(t *testing.T) {
			s2 := strings.Join(append(append([]string(nil), "!!invalidheader!!"), parts[1:]...), ".")
			_, err := jwe.Parse([]byte(s2))
			require.Error(t, err, `should fail to parse compact format with invalid header`)
		})
		t.Run("Invalid encrypted key", func(t *testing.T) {
			s2 := strings.Join(append(append(append([]string(nil), parts[0]), "!!invalidenckey!!"), parts[2:]...), ".")
			_, err := jwe.Parse([]byte(s2))
			require.Error(t, err, `should fail to parse compact format with invalid encrypted key`)
		})
		t.Run("Invalid initialization vector", func(t *testing.T) {
			s2 := strings.Join(append(append(append([]string(nil), parts[:2]...), "!!invalidiv!!"), parts[3:]...), ".")
			_, err := jwe.Parse([]byte(s2))
			require.Error(t, err, `should fail to parse compact format with invalid initialization vector`)
		})
		t.Run("Invalid content", func(t *testing.T) {
			s2 := strings.Join(append(append(append([]string(nil), parts[:3]...), "!!invalidcontent!!"), parts[4:]...), ".")
			_, err := jwe.Parse([]byte(s2))
			require.Error(t, err, `should fail to parse compact format with invalid content`)
		})
		t.Run("Invalid tag", func(t *testing.T) {
			s2 := strings.Join(append(parts[:4], "!!invalidtag!!"), ".")
			_, err := jwe.Parse([]byte(s2))
			require.Error(t, err, `should fail to parse compact format with invalid tag`)
		})
		t.Run("Too many parts", func(t *testing.T) {
			s2 := s + "."
			_, err := jwe.Parse([]byte(s2))
			require.Error(t, err, `should fail to parse compact format with too many parts`)
		})
	})
	t.Run("JSON format", func(t *testing.T) {
		msg, err := jwe.Parse([]byte(s))
		require.NoError(t, err, "Parsing JWE is successful")

		buf, err := json.Marshal(msg)
		require.NoError(t, err, "Serializing to JSON format should succeed")

		msg2, err := jwe.Parse(buf)
		require.NoError(t, err, "Parsing JWE in JSON format should succeed")
		requireCompactJSONFields(t, msg, msg2)
		plaintext, err := jwe.Decrypt(buf, jwe.WithKey(jwa.RSA_OAEP(), &rsaPrivKey))
		require.NoError(t, err)
		require.Equal(t, examplePayload, string(plaintext))
	})
}

// This test parses the example found in https://tools.ietf.org/html/rfc7516#appendix-A.1,
// and checks if we can roundtrip to the same compact serialization format.
func TestParse_RSAES_OAEP_AES_GCM(t *testing.T) {
	const payload = `The true sign of intelligence is not knowledge but imagination.`
	const serialized = `eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg.48V1_ALb6US04U3b.5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvSkQ`
	var jwkstr = []byte(`
     {"kty":"RSA",
      "n":"oahUIoWw0K0usKNuOR6H4wkf4oBUXHTxRvgb48E-BVvxkeDNjbC4he8rUWcJoZmds2h7M70imEVhRU5djINXtqllXI4DFqcI1DgjT9LewND8MW2Krf3Spsk_ZkoFnilakGygTwpZ3uesH-PFABNIUYpOiN15dsQRkgr0vEhxN92i2asbOenSZeyaxziK72UwxrrKoExv6kc5twXTq4h-QChLOln0_mtUZwfsRaMStPs6mS6XrgxnxbWhojf663tuEQueGC-FCMfra36C9knDFGzKsNa7LZK2djYgyD3JR_MB_4NUJW_TqOQtwHYbxevoJArm-L5StowjzGy-_bq6Gw",
      "e":"AQAB",
      "d":"kLdtIj6GbDks_ApCSTYQtelcNttlKiOyPzMrXHeI-yk1F7-kpDxY4-WY5NWV5KntaEeXS1j82E375xxhWMHXyvjYecPT9fpwR_M9gV8n9Hrh2anTpTD93Dt62ypW3yDsJzBnTnrYu1iwWRgBKrEYY46qAZIrA2xAwnm2X7uGR1hghkqDp0Vqj3kbSCz1XyfCs6_LehBwtxHIyh8Ripy40p24moOAbgxVw3rxT_vlt3UVe4WO3JkJOzlpUf-KTVI2Ptgm-dARxTEtE-id-4OJr0h-K-VFs3VSndVTIznSxfyrj8ILL6MG_Uv8YAu7VILSB3lOW085-4qE3DzgrTjgyQ",
      "p":"1r52Xk46c-LsfB5P442p7atdPUrxQSy4mti_tZI3Mgf2EuFVbUoDBvaRQ-SWxkbkmoEzL7JXroSBjSrK3YIQgYdMgyAEPTPjXv_hI2_1eTSPVZfzL0lffNn03IXqWF5MDFuoUYE0hzb2vhrlN_rKrbfDIwUbTrjjgieRbwC6Cl0",
      "q":"wLb35x7hmQWZsWJmB_vle87ihgZ19S8lBEROLIsZG4ayZVe9Hi9gDVCOBmUDdaDYVTSNx_8Fyw1YYa9XGrGnDew00J28cRUoeBB_jKI1oma0Orv1T9aXIWxKwd4gvxFImOWr3QRL9KEBRzk2RatUBnmDZJTIAfwTs0g68UZHvtc",
      "dp":"ZK-YwE7diUh0qR1tR7w8WHtolDx3MZ_OTowiFvgfeQ3SiresXjm9gZ5KLhMXvo-uz-KUJWDxS5pFQ_M0evdo1dKiRTjVw_x4NyqyXPM5nULPkcpU827rnpZzAJKpdhWAgqrXGKAECQH0Xt4taznjnd_zVpAmZZq60WPMBMfKcuE",
      "dq":"Dq0gfgJ1DdFGXiLvQEZnuKEN0UUmsJBxkjydc3j4ZYdBiMRAy86x0vHCjywcMlYYg4yoC4YZa9hNVcsjqA3FeiL19rk8g6Qn29Tt0cj8qqyFpz9vNDBUfCAiJVeESOjJDZPYHdHY8v1b-o-Z2X5tvLx-TCekf7oxyeKDUqKWjis",
      "qi":"VIMpMYbPf47dT1w_zDUXfPimsSegnMOA1zTaX7aGk_8urY6R8-ZW1FxU7AlWAyLWybqq6t16VFd7hQd0y6flUK4SlOydB61gwanOsXGOAOv82cHq0E3eL4HrtZkUuKvnPrMnsUUFlfUdybVzxyjz9JF_XyaY14ardLSjf4L_FNY"
     }`)

	privkey, err := jwk.ParseKey(jwkstr)
	require.NoError(t, err, `parsing jwk should succeed`)

	rawkey, err := jwk.Export[*rsa.PrivateKey](privkey)
	require.NoError(t, err, `obtaining raw key should succeed`)

	msg := jwe.NewMessage()
	plaintext, err := jwe.Decrypt([]byte(serialized), jwe.WithKey(jwa.RSA_OAEP(), rawkey), jwe.WithMessage(msg))
	require.NoError(t, err, "jwe.Decrypt should be successful")
	require.Equal(t, 1, len(msg.Recipients()), "message recipients header length is 1")
	require.Equal(t, payload, string(plaintext), "decrypted value does not match")

	templates := []*struct {
		Name     string
		Options  []jwe.EncryptOption
		Expected string
	}{
		{
			Name:     "Compact",
			Options:  []jwe.EncryptOption{jwe.WithCompact()},
			Expected: serialized,
		},
		{
			Name:     "JSON",
			Options:  []jwe.EncryptOption{jwe.WithJSON()},
			Expected: `{"ciphertext":"5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A","iv":"48V1_ALb6US04U3b","protected":"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ","header":{"alg":"RSA-OAEP"},"encrypted_key":"OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg","tag":"XFBoMYUZodetZdvTiFvSkQ"}`,
		},
		{
			Name:    "JSON (Pretty)",
			Options: []jwe.EncryptOption{jwe.WithJSON(jwe.WithPretty(true))},
			Expected: `{
  "ciphertext": "5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A",
  "iv": "48V1_ALb6US04U3b",
  "protected": "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ",
  "header": {
    "alg": "RSA-OAEP"
  },
  "encrypted_key": "OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg",
  "tag": "XFBoMYUZodetZdvTiFvSkQ"
}`,
		},
	}

	testcases := make([]struct {
		Name     string
		Options  []jwe.EncryptOption
		Expected string
	}, 0, 2*len(templates))

	for _, tmpl := range templates {
		options := make([]jwe.EncryptOption, len(tmpl.Options), len(tmpl.Options)+2)
		copy(options, tmpl.Options)

		for _, compression := range []jwa.CompressionAlgorithm{jwa.NoCompress(), jwa.Deflate()} {
			compName := compression.String()
			if compName == "" {
				compName = "none"
			}

			testcases = append(testcases, struct {
				Name     string
				Options  []jwe.EncryptOption
				Expected string
			}{
				Name:     tmpl.Name + " (compression=" + compName + ")",
				Options:  append(options, jwe.WithCompress(compression)),
				Expected: tmpl.Expected,
			})
		}
	}

	for _, tc := range testcases {
		t.Run(tc.Name, func(t *testing.T) {
			options := tc.Options
			options = append(options, jwe.WithKey(jwa.RSA_OAEP(), rawkey.PublicKey))

			encrypted, err := jwe.Encrypt(plaintext, options...)
			require.NoError(t, err, "jwe.Encrypt should succeed")
			t.Logf("%s", encrypted)

			t.Run("WithKey", func(t *testing.T) {
				plaintext, err = jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), rawkey))
				require.NoError(t, err, "jwe.Decrypt should succeed")
				require.Equal(t, payload, string(plaintext), "jwe.Decrypt should produce the same plaintext")
			})
			t.Run("WithKeySet", func(t *testing.T) {
				pkJwk, err := jwk.Import[jwk.Key](rawkey)
				require.NoError(t, err, `jwk.New should succeed`)
				require.NoError(t, pkJwk.Set(jwe.AlgorithmKey, jwa.RSA_OAEP()), `jwk.Set should succeed`)
				set := jwk.NewSet()
				set.AddKey(pkJwk)

				var used any
				plaintext, err = jwe.Decrypt(encrypted, jwe.WithKeySet(set, jwe.WithRequireKid(false)), jwe.WithKeyUsed(&used))
				require.NoError(t, err)
				require.Equal(t, payload, string(plaintext), "jwe.Decrypt should produce the same plaintext")
				require.Equal(t, pkJwk, used)
			})
			t.Run("WithKeySet (JWK without alg)", func(t *testing.T) {
				// Keys from JWK Sets that omit "alg" are selectable with
				// jwe.WithInferAlgorithmFromKey(true) when the recipient's
				// header declares the algorithm.
				pkJwk, err := jwk.Import[jwk.Key](rawkey)
				require.NoError(t, err, `jwk.Import should succeed`)
				_, hasAlg := pkJwk.Algorithm()
				require.False(t, hasAlg, `imported JWK should have no "alg" field`)
				set := jwk.NewSet()
				require.NoError(t, set.AddKey(pkJwk))

				var used any
				plaintext, err = jwe.Decrypt(encrypted, jwe.WithKeySet(set, jwe.WithRequireKid(false), jwe.WithInferAlgorithmFromKey(true)), jwe.WithKeyUsed(&used))
				require.NoError(t, err, `jwe.Decrypt with alg-less JWK should succeed`)
				require.Equal(t, payload, string(plaintext), "jwe.Decrypt should produce the same plaintext")
				require.Equal(t, pkJwk, used)
			})
		})
	}

	// Test direct marshaling and unmarshaling
	t.Run("Marshal/Unmarshal", func(t *testing.T) {
		buf, err := json.Marshal(msg)
		require.NoError(t, err, `json.Marshal should succeed`)

		m2 := jwe.NewMessage()
		require.NoError(t, json.Unmarshal(buf, m2), `json.Unmarshal should succeed`)
		requireCompactJSONFields(t, msg, m2)
		plaintext, err := jwe.Decrypt(buf, jwe.WithKey(jwa.RSA_OAEP(), rawkey))
		require.NoError(t, err)
		require.Equal(t, payload, string(plaintext))
	})
}

// https://tools.ietf.org/html/rfc7516#appendix-A.1.
func TestRoundtrip_RSAES_OAEP_AES_GCM(t *testing.T) {
	var plaintext = []byte{
		84, 104, 101, 32, 116, 114, 117, 101, 32, 115, 105, 103, 110, 32,
		111, 102, 32, 105, 110, 116, 101, 108, 108, 105, 103, 101, 110, 99,
		101, 32, 105, 115, 32, 110, 111, 116, 32, 107, 110, 111, 119, 108,
		101, 100, 103, 101, 32, 98, 117, 116, 32, 105, 109, 97, 103, 105,
		110, 97, 116, 105, 111, 110, 46,
	}

	iterations := 100
	if testing.Short() {
		iterations = 1
	}

	for range iterations {
		encrypted, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.RSA_OAEP(), &rsaPrivKey.PublicKey))
		require.NoError(t, err, "Encrypt should succeed")

		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), rsaPrivKey))
		require.NoError(t, err, "Decrypt should succeed")
		require.Equal(t, plaintext, decrypted, "Decrypted content should match")
	}
}

func TestRoundtrip_RSA1_5_A128CBC_HS256(t *testing.T) {
	var plaintext = []byte{
		76, 105, 118, 101, 32, 108, 111, 110, 103, 32, 97, 110, 100, 32,
		112, 114, 111, 115, 112, 101, 114, 46,
	}

	iterations := 100
	if testing.Short() {
		iterations = 1
	}

	for range iterations {
		encrypted, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.RSA1_5(), &rsaPrivKey.PublicKey), jwe.WithContentEncryption(jwa.A128CBC_HS256()))
		require.NoError(t, err, "Encrypt is successful")

		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA1_5(), rsaPrivKey))
		require.NoError(t, err, "Decrypt successful")
		require.Equal(t, plaintext, decrypted, "Decrypted correct plaintext")
	}
}

// https://tools.ietf.org/html/rfc7516#appendix-A.3. Note that cek is dynamically
// generated, so the encrypted values will NOT match that of the RFC.
func TestEncode_A128KW_A128CBC_HS256(t *testing.T) {
	var plaintext = []byte{
		76, 105, 118, 101, 32, 108, 111, 110, 103, 32, 97, 110, 100, 32,
		112, 114, 111, 115, 112, 101, 114, 46,
	}
	var sharedkey = []byte{
		25, 172, 32, 130, 225, 114, 26, 181, 138, 106, 254, 192, 95, 133, 74, 82,
	}

	iterations := 100
	if testing.Short() {
		iterations = 1
	}

	for range iterations {
		encrypted, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.A128KW(), sharedkey), jwe.WithContentEncryption(jwa.A128CBC_HS256()))
		require.NoError(t, err, "Encrypt is successful")

		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.A128KW(), sharedkey))
		require.NoError(t, err, "Decrypt successful")
		require.Equal(t, plaintext, decrypted, "Decrypted correct plaintext")
	}
}

//nolint:thelper
func testEncodeECDHWithKey(t *testing.T, privkey any, pubkey any) {
	plaintext := []byte("Lorem ipsum")

	algorithms := []jwa.KeyEncryptionAlgorithm{
		jwa.ECDH_ES(),
		jwa.ECDH_ES_A256KW(),
		jwa.ECDH_ES_A192KW(),
		jwa.ECDH_ES_A128KW(),
	}

	for _, alg := range algorithms {
		t.Run(alg.String(), func(t *testing.T) {
			encrypted, err := jwe.Encrypt(plaintext, jwe.WithKey(alg, pubkey))
			require.NoError(t, err, "Encrypt succeeds")

			_, err = jwe.Parse(encrypted)
			require.NoError(t, err, `jwe.Parse should succeed`)

			decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(alg, privkey))
			require.NoError(t, err, "Decrypt succeeds")
			t.Logf("%s", decrypted)
		})
	}
}

func TestEncode_ECDH(t *testing.T) {
	curves := []elliptic.Curve{
		elliptic.P256(),
		elliptic.P384(),
		elliptic.P521(),
	}
	for _, crv := range curves {
		t.Run(crv.Params().Name, func(t *testing.T) {
			privkey, err := ecdsa.GenerateKey(crv, rand.Reader)
			require.NoError(t, err, `ecdsa.GenerateKey should succeed`)
			testEncodeECDHWithKey(t, privkey, &privkey.PublicKey)
		})
	}
}

func TestEncode_X25519(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err, `ecdh.X25519().GenerateKey should succeed`)

	testEncodeECDHWithKey(t, priv, priv.Public())
}

func Test_GHIssue207(t *testing.T) {
	const plaintext = "hi\n"
	var testcases = []struct {
		Algorithm  jwa.KeyEncryptionAlgorithm
		Key        string
		Data       string
		Thumbprint string
		Name       string
	}{
		{
			Name:       `ECDH-ES`,
			Key:        `{"alg":"ECDH-ES","crv":"P-521","d":"ARxUkIjnB7pjFzM2OIIFcclR-4qbZwv7DoC96cksPKyvVWOkEsZ0CK6deM4AC6G5GClR5TXWMQVC_bNDmfuwPPqF","key_ops":["wrapKey","unwrapKey"],"kty":"EC","x":"ACewmG5j0POUDQw3rIqFQozK_6yXUsfNjiZtWqQOU7MXsSKK9RsRS8ySmeTG14heUpbbnrC9VdYKSOUGkYnYUl2Y","y":"ACkXSOma_FP93R3u5uYX7gUOlM0LDkNsij9dVFPbafF8hlfYEnUGit2o-tt7W0Zq3t38jEhpjUoGgM04JDJ6_m0x"}`,
			Data:       `{"ciphertext":"sp0cLt4Rx1p0Ax0Q1OZj7w","header":{"alg":"ECDH-ES","epk":{"crv":"P-521","kty":"EC","x":"APMKQpje5vu39-eS_LX_g15stqbNZ37GgYimW8PZf7d_OOuAygK2YlINYnPoUybrxkoaLRPhbmxc9MBWFdaY8SXx","y":"AMpq4DFi6w-pfnprO58CkfX-ncXtJ8fvox2Ej8Ey3ZY1xjVUtbDJCDCjY53snYaNCEjnFQPAn-IkAG90p2Xcm8ut"}},"iv":"Fjnb5uUWp9euqp1MK_hT4A","protected":"eyJlbmMiOiJBMjU2Q0JDLUhTNTEyIn0","tag":"6nhiy-vyqwVjpy08jrorTpWqvam66HdKxU36XsE3Z3s"}`,
			Thumbprint: `0_6x6e2sZKeq3ka0QV0PEkJagqg`,
		},
		{
			Name:       `ECDH-ES+A256KW`,
			Key:        `{"alg":"ECDH-ES+A256KW","crv":"P-521","d":"AcH8h_ctsMnopTiCH7wiuM-nAb1CNikC0ubcOZQDLYSVEw93h6_D57aD7DLWbjIsVNzn7Qq8P-kRiTYVoH5GTQVg","key_ops":["wrapKey","unwrapKey"],"kty":"EC","x":"AAQoEbNeiG3ExYj9bJLGFn4h_bFjERfIcmpQMW5KWlFhqcXTFg0g8-5YWjdJXdNmO_2EuaKe7zOvEq8dCFCb12-R","y":"Ad8E2jp6FSCSd8laERqIt67A2T-MIqQE5301jNYb5SMsCSV1rs1McyvhzHaclYcqTUptoA-rW5kNS9N5124XPHky"}`,
			Data:       `{"ciphertext":"evXmzoQ5TWQvEXdpv9ZCBQ","encrypted_key":"ceVsjF-0LhziK75oHRC-C539hlFJMSbub015a3YtIBgCt7c0IRzkzwoOvo_Jf44FXZi0Vd-4fvDjRkZDzx9DcuDd4ASYDLvW","header":{"alg":"ECDH-ES+A256KW","epk":{"crv":"P-521","kty":"EC","x":"Aad7PFl9cct7WcfM3b_LNkhCHfCotW_nRuarX7GACDyyZkr2dd1g6r3rz-8r2-AyOGD9gc2nhrTEjVHT2W7eu65U","y":"Ab0Mj6BK8g3Fok6oyFlkvKOyquEVxeeJOlsyXKYBputPxFT5Gljr2FoJdViAxVspoSiw1K5oG1h59UBJgPWG4GQV"}},"iv":"KsJgq2xyzE1dZi2BM2xf5g","protected":"eyJlbmMiOiJBMjU2Q0JDLUhTNTEyIn0","tag":"b6m_nW9vfk6xJugm_-Uuj4cbAQh9ECelLc1ZBfO86L0"}`,
			Thumbprint: `G4OtKQL_qr9Q57atNOU6SJnJxB8`,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.Name, func(t *testing.T) {
			webKey, err := jwk.ParseKey([]byte(tc.Key))
			require.NoError(t, err, `jwk.ParseKey should succeed`)

			thumbprint, err := webKey.Thumbprint(crypto.SHA1)
			require.NoError(t, err, `jwk.Thumbprint should succeed`)
			require.Equal(t, base64.RawURLEncoding.EncodeToString(thumbprint), tc.Thumbprint, `thumbprints should match`)

			key, err := jwk.Export[*ecdsa.PrivateKey](webKey)
			require.NoError(t, err, `jwk.Export should succeed`)

			decrypted, err := jwe.Decrypt([]byte(tc.Data), jwe.WithKeyProvider(jwe.KeyProviderFunc(func(_ context.Context, sink jwe.KeySink, r jwe.Recipient, _ *jwe.Message) error {
				alg, ok := r.Headers().Algorithm()
				if !ok {
					return fmt.Errorf(`attempted to fetch algorithm, could not find it`)
				}
				sink.Key(alg, key)
				return nil
			})))
			require.NoError(t, err, `jwe.Decrypt should succeed`)
			require.Equal(t, string(decrypted), plaintext, `plaintext should match`)
		})
	}
}

// TestJWEEmptyPlaintextRoundTrip checks that AES-GCM with an empty plaintext
// round-trips through compact and JSON serialization. The ciphertext is empty,
// but the JSON "ciphertext" member is still required.
func TestJWEEmptyPlaintextRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		alg     jwa.ContentEncryptionAlgorithm
		keySize int
	}{{jwa.A128GCM(), 16}, {jwa.A192GCM(), 24}, {jwa.A256GCM(), 32}} {
		for _, useJSON := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/json=%t", tc.alg, useJSON), func(t *testing.T) {
				key := bytes.Repeat([]byte{1}, tc.keySize)
				opts := []jwe.EncryptOption{jwe.WithKey(jwa.DIRECT(), key), jwe.WithContentEncryption(tc.alg)}
				if useJSON {
					opts = append(opts, jwe.WithJSON())
				}
				encrypted, err := jwe.Encrypt([]byte{}, opts...)
				require.NoError(t, err)
				if useJSON {
					var members map[string]json.RawMessage
					require.NoError(t, json.Unmarshal(encrypted, &members))
					require.Equal(t, json.RawMessage(`""`), members["ciphertext"], "empty ciphertext is a required JSON member")
				}
				decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.DIRECT(), key))
				require.NoError(t, err)
				require.Empty(t, decrypted)
				message, err := jwe.Parse(encrypted)
				require.NoError(t, err)
				require.Empty(t, message.CipherText())
				require.Len(t, message.InitializationVector(), 12, "RFC 7518 section 5.3 requires a 96-bit IV")
				require.Len(t, message.Tag(), 16, "RFC 7518 section 5.3 requires a 128-bit authentication tag")
				serialized, err := json.Marshal(message)
				require.NoError(t, err)
				decrypted, err = jwe.Decrypt(serialized, jwe.WithKey(jwa.DIRECT(), key))
				require.NoError(t, err)
				require.Empty(t, decrypted)
				tag := bytes.Clone(message.Tag())
				tag[0] ^= 1
				require.NoError(t, message.Set(jwe.TagKey, tag))
				tampered, err := json.Marshal(message)
				require.NoError(t, err)
				_, err = jwe.Decrypt(tampered, jwe.WithKey(jwa.DIRECT(), key))
				require.ErrorIs(t, err, jwe.DecryptError(), "empty plaintext still requires authentication")
			})
		}
	}
}

// tests direct key encryption by encrypting-decrypting a plaintext
func TestEncode_Direct(t *testing.T) {
	testcases := []*struct {
		Algorithm jwa.ContentEncryptionAlgorithm
		KeySize   int // in bytes
		Error     bool
	}{
		{
			Algorithm: jwa.A128CBC_HS256(),
			KeySize:   32,
		},
		{
			Algorithm: jwa.A128GCM(),
			KeySize:   16,
		},
		{
			Algorithm: jwa.A192CBC_HS384(),
			KeySize:   48,
		},
		{
			Algorithm: jwa.A192GCM(),
			KeySize:   24,
		},
		{
			Algorithm: jwa.A256CBC_HS512(),
			KeySize:   64,
		},
		{
			Algorithm: jwa.A256GCM(),
			KeySize:   32,
		},
		// Test with wrong alg <-> key size combinations.

		// Test for gh-1366
		// Prior to v3.0.1, this did not error. It only passed because the original
		// code was doing `actual_keysize/2` and passing 16 bytes out of the total
		// 32 bytes, resulting in the aes.NewCipher function using AES-128 instead of AES-256.
		//
		// It wouldn't have worked for A192CBC_HS384, because if you
		// provided 24 bytes instead of 48, the key size would be 12, and
		// aes.NewCipher would barf.
		{
			Algorithm: jwa.A256CBC_HS512(),
			KeySize:   32,
			Error:     true,
		},
		// Sanity for HS384. This never went through, but just in case
		{
			Algorithm: jwa.A192CBC_HS384(),
			KeySize:   24,
			Error:     true,
		},
	}
	plaintext := []byte("Lorem ipsum")

	for _, tc := range testcases {
		t.Run(tc.Algorithm.String(), func(t *testing.T) {
			key := make([]byte, tc.KeySize)
			for n := 0; n < len(key); {
				w := copy(key[n:], []byte(`12345678`))
				n += w
			}

			encrypted, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.DIRECT(), key), jwe.WithContentEncryption(tc.Algorithm))
			if tc.Error {
				require.Error(t, err, `jwe.Encrypt should fail`)
				// we can't continue
				return
			}
			require.NoError(t, err, `jwe.Encrypt should succeed`)
			decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.DIRECT(), key))
			require.NoError(t, err, `jwe.Decrypt should succeed`)
			require.Equal(t, plaintext, decrypted, `jwe.Decrypt should match input plaintext`)
		})
	}
}

// Decrypts messages generated by `jose` tool. It helps check compatibility with other jwx implementations.
func TestDecodePredefined_Direct(t *testing.T) {
	var testcases = []struct {
		Algorithm  jwa.ContentEncryptionAlgorithm
		Key        string // generated with 'jose jwk gen -i '{"alg":"A128GCM"}' -o key.jwk'
		Thumbprint string // generated with 'jose jwk thp -i key.jwk`
		Data       string // generated with 'jose jwe enc -I msg.txt -k key.jwk -o msg.jwe'
	}{
		{
			jwa.A128CBC_HS256(),
			`{"alg":"A128GCM","k":"9hexZKVSV9pZhPNzgXiD8g","key_ops":["encrypt","decrypt"],"kty":"oct"}`,
			`RwW22IemrIJLFwlqZ-OQUe_Lnbo`,
			`{"ciphertext":"FX_px9cuyO_hZfo","encrypted_key":"","header":{"alg":"dir"},"iv":"Z9CRJCFPtpEI5Pwq","protected":"eyJlbmMiOiJBMTI4R0NNIn0","tag":"1iq0MNDX40XVtqGYinhUtQ"}`,
		},
		{
			jwa.A128GCM(),
			`{"alg":"A128GCM","k":"9hexZKVSV9pZhPNzgXiD8g","key_ops":["encrypt","decrypt"],"kty":"oct"}`,
			`RwW22IemrIJLFwlqZ-OQUe_Lnbo`,
			`{"ciphertext":"FX_px9cuyO_hZfo","encrypted_key":"","header":{"alg":"dir"},"iv":"Z9CRJCFPtpEI5Pwq","protected":"eyJlbmMiOiJBMTI4R0NNIn0","tag":"1iq0MNDX40XVtqGYinhUtQ"}`,
		},
		{
			jwa.A192CBC_HS384(),
			`{"alg":"A128GCM","k":"9hexZKVSV9pZhPNzgXiD8g","key_ops":["encrypt","decrypt"],"kty":"oct"}`,
			`RwW22IemrIJLFwlqZ-OQUe_Lnbo`,
			`{"ciphertext":"FX_px9cuyO_hZfo","encrypted_key":"","header":{"alg":"dir"},"iv":"Z9CRJCFPtpEI5Pwq","protected":"eyJlbmMiOiJBMTI4R0NNIn0","tag":"1iq0MNDX40XVtqGYinhUtQ"}`,
		},
		{
			jwa.A192GCM(),
			`{"alg":"A128GCM","k":"9hexZKVSV9pZhPNzgXiD8g","key_ops":["encrypt","decrypt"],"kty":"oct"}`,
			`RwW22IemrIJLFwlqZ-OQUe_Lnbo`,
			`{"ciphertext":"FX_px9cuyO_hZfo","encrypted_key":"","header":{"alg":"dir"},"iv":"Z9CRJCFPtpEI5Pwq","protected":"eyJlbmMiOiJBMTI4R0NNIn0","tag":"1iq0MNDX40XVtqGYinhUtQ"}`,
		},
		{
			jwa.A256CBC_HS512(),
			`{"alg":"A128GCM","k":"9hexZKVSV9pZhPNzgXiD8g","key_ops":["encrypt","decrypt"],"kty":"oct"}`,
			`RwW22IemrIJLFwlqZ-OQUe_Lnbo`,
			`{"ciphertext":"FX_px9cuyO_hZfo","encrypted_key":"","header":{"alg":"dir"},"iv":"Z9CRJCFPtpEI5Pwq","protected":"eyJlbmMiOiJBMTI4R0NNIn0","tag":"1iq0MNDX40XVtqGYinhUtQ"}`,
		},
		{
			jwa.A256GCM(),
			`{"alg":"A128GCM","k":"9hexZKVSV9pZhPNzgXiD8g","key_ops":["encrypt","decrypt"],"kty":"oct"}`,
			`RwW22IemrIJLFwlqZ-OQUe_Lnbo`,
			`{"ciphertext":"FX_px9cuyO_hZfo","encrypted_key":"","header":{"alg":"dir"},"iv":"Z9CRJCFPtpEI5Pwq","protected":"eyJlbmMiOiJBMTI4R0NNIn0","tag":"1iq0MNDX40XVtqGYinhUtQ"}`,
		},
	}
	plaintext := "Lorem ipsum"

	for _, tc := range testcases {
		t.Run(tc.Algorithm.String(), func(t *testing.T) {
			webKey, err := jwk.ParseKey([]byte(tc.Key))
			require.NoError(t, err, `jwk.ParseKey should succeed`)

			thumbprint, err := webKey.Thumbprint(crypto.SHA1)
			require.NoError(t, err, `jwk.Thumbprint should succeed`)
			require.Equal(t, base64.RawURLEncoding.EncodeToString(thumbprint), tc.Thumbprint, `thumbprints should match`)

			key, err := jwk.Export[[]byte](webKey)
			require.NoError(t, err, `jwk.Export should succeed`)

			decrypted, err := jwe.Decrypt([]byte(tc.Data), jwe.WithKey(jwa.DIRECT(), key))
			require.NoError(t, err, `jwe.Decrypt should succeed`)
			require.Equal(t, plaintext, string(decrypted), `plaintext should match`)
		})
	}
}

func TestGHIssue230(t *testing.T) {
	t.Parallel()

	const data = `{"ciphertext":"wko","encrypted_key":"","iv":"y-wj7nfa-T8XG58z","protected":"eyJhbGciOiJkaXIiLCJjbGV2aXMiOnsicGluIjoidHBtMiIsInRwbTIiOnsiaGFzaCI6InNoYTI1NiIsImp3a19wcml2IjoiQU80QUlCSTFRYjQ2SHZXUmNSRHVxRXdoN2ZWc3hSNE91MVhsOHBRX2hMMTlPeUc3QUJDVG80S2RqWEZYcEFUOWtLeWptVVJPOTVBaXc4U1o4MGZXRmtDMGdEazJLTXEtamJTZU1wcFZFaFJaWEpxQmhWNXVGZ1V0T0J4eUFjRzFZRjhFMW5Ob1dPWk9Eek5EUkRrOE1ZVWZrWVNpS0ZKb2pPZ0UxSjRIZkRoM0lBelY2MFR6V2NWcXJ0QnlwX2EyZ1V2a0JqcGpTeVF2Nmc2amJMSXpEaG10VnZLMmxDazhlMjUzdG1MSDNPQWk0Q0tZcWFZY0tjTTltSTdTRXBpVldlSjZZVFBEdmtORndpa0tNRjE3czVYQUlFUjZpczNNTVBpNkZTOWQ3ZmdMV25hUkpabDVNNUJDMldxN2NsVmYiLCJqd2tfcHViIjoiQUM0QUNBQUxBQUFFMGdBQUFCQUFJREpTSVhRSVVocjVPaDVkNXZWaWVGUDBmZG9pVFd3S1RicXJRRVRhVmx4QyIsImtleSI6ImVjYyJ9fSwiZW5jIjoiQTI1NkdDTSJ9","tag":"lir7v9YbCCZQKf5-yJ0BTQ"}`

	msg, err := jwe.Parse([]byte(data))
	require.NoError(t, err, `jwe.Parse should succeed`)

	compact, err := jwe.Compact(msg)
	require.NoError(t, err, `jwe.Compact should succeed`)

	msg2, err := jwe.Parse(compact)
	require.NoError(t, err, `jwe.Parse should succeed`)
	require.Equal(t, msg, msg2, `data -> msg -> compact -> msg2 produces msg == msg2`)
}

func TestReadFile(t *testing.T) {
	const s = `eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg.48V1_ALb6US04U3b.5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvSkQ`

	f, err := os.CreateTemp(t.TempDir(), "test-read-file-*.jwe")
	require.NoError(t, err, `os.CreateTemp should succeed`)
	defer f.Close()

	fmt.Fprintf(f, "%s", s)

	_, err = jwe.ParseFS(os.DirFS(filepath.Dir(f.Name())), filepath.Base(f.Name()))
	require.NoError(t, err, `jwe.ParseFS should succeed`)

	_, err = jwe.ReadFile(f.Name())
	require.NoError(t, err, `jwe.ReadFile should succeed`)
}

func TestCustomField(t *testing.T) {
	// XXX has global effect!!!
	const rfc3339Key = `x-test-rfc3339`
	const rfc1123Key = `x-test-rfc1123`
	jwe.RegisterCustomField[time.Time](rfc3339Key)
	jwe.RegisterCustomDecoder(rfc1123Key, jwe.CustomDecodeFunc[time.Time](func(data []byte) (time.Time, error) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return time.Time{}, err
		}
		return time.Parse(time.RFC1123, s)
	}))

	defer jwe.UnregisterCustomField(rfc3339Key)
	defer jwe.UnregisterCustomField(rfc1123Key)

	expected := time.Date(2015, 11, 4, 5, 12, 52, 0, time.UTC)
	rfc3339bytes, _ := expected.MarshalText() // RFC3339
	rfc1123bytes := expected.Format(time.RFC1123)

	plaintext := []byte("Hello, World!")
	rsakey, err := jwxtest.GenerateRsaJwk()
	require.NoError(t, err, `jwxtest.GenerateRsaJwk() should succeed`)

	pubkey, err := jwk.PublicKeyOf(rsakey)
	require.NoError(t, err, `jwk.PublicKeyOf() should succeed`)

	t.Run("jwe.Parse", func(t *testing.T) {
		protected := jwe.NewHeaders()
		protected.Set(rfc3339Key, string(rfc3339bytes))
		protected.Set(rfc1123Key, rfc1123bytes)

		encrypted, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.RSA_OAEP(), pubkey), jwe.WithProtectedHeaders(protected))
		require.NoError(t, err, `jwe.Encrypt should succeed`)
		msg, err := jwe.Parse(encrypted)
		require.NoError(t, err, `jwe.Parse should succeed`)
		for _, key := range []string{rfc3339Key, rfc1123Key} {
			fieldV, ok := msg.ProtectedHeaders().Field(key)
			require.True(t, ok, `msg.Field(%q) should succeed`, key)
			v, ok := fieldV.(time.Time)
			require.True(t, ok, `value should be time.Time`)
			require.Equal(t, expected, v, `values should match`)
		}
	})
	t.Run("json.Unmarshal", func(t *testing.T) {
		protected := jwe.NewHeaders()
		protected.Set(rfc3339Key, string(rfc3339bytes))
		protected.Set(rfc1123Key, rfc1123bytes)

		encrypted, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.RSA_OAEP(), pubkey), jwe.WithProtectedHeaders(protected), jwe.WithJSON())
		require.NoError(t, err, `jwe.Encrypt should succeed`)
		msg := jwe.NewMessage()
		require.NoError(t, json.Unmarshal(encrypted, msg), `json.Unmarshal should succeed`)

		for _, key := range []string{rfc3339Key, rfc1123Key} {
			fieldV, ok := msg.ProtectedHeaders().Field(key)
			require.True(t, ok, `msg.Field(%q) should succeed`, key)
			v, ok := fieldV.(time.Time)
			require.True(t, ok, `value should be time.Time`)
			require.Equal(t, expected, v, `values should match`)
		}
	})
}

func TestGH554(t *testing.T) {
	const keyID = `very-secret-key`
	const plaintext = `hello world!`
	privkey, err := jwxtest.GenerateEcdsaJwk(jwa.P256())
	require.NoError(t, err, `jwxtest.GenerateEcdsaJwk() should succeed`)

	_ = privkey.Set(jwk.KeyIDKey, keyID)

	pubkey, err := jwk.PublicKeyOf(privkey)
	require.NoError(t, err, `jwk.PublicKeyOf() should succeed`)
	kid, ok := pubkey.KeyID()
	require.True(t, ok, `key ID should be present`)
	require.Equal(t, keyID, kid, `key ID should match`)

	encrypted, err := jwe.Encrypt([]byte(plaintext), jwe.WithKey(jwa.ECDH_ES(), pubkey))
	require.NoError(t, err, `jwk.Encrypt() should succeed`)

	msg, err := jwe.Parse(encrypted)
	require.NoError(t, err, `jwe.Parse() should succeed`)

	recipients := msg.Recipients()

	// The epk must have the same key ID as the original
	epkKid, ok := recipients[0].Headers().KeyID()
	require.True(t, ok, `key ID should be present`)
	require.Equal(t, keyID, epkKid, `key ID in epk should match`)
}

func TestGH803(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err, `ecdsa.GenerateKey should succeed`)

	payload := []byte("Lorem Ipsum")
	apu := []byte(`Alice`)
	apv := []byte(`Bob`)
	hdrs := jwe.NewHeaders()
	hdrs.Set(jwe.AgreementPartyUInfoKey, apu)
	hdrs.Set(jwe.AgreementPartyVInfoKey, apv)
	encrypted, err := jwe.Encrypt(
		payload,
		jwe.WithJSON(),
		jwe.WithKey(jwa.ECDH_ES(), privateKey.PublicKey, jwe.WithPerRecipientHeaders(hdrs)),
		jwe.WithContentEncryption(jwa.A128GCM()),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	var msg jwe.Message
	decrypted, err := jwe.Decrypt(
		encrypted,
		jwe.WithKey(jwa.ECDH_ES(), privateKey),
		jwe.WithMessage(&msg),
	)
	require.NoError(t, err, `jwe.Decrypt should succeed`)
	require.Equal(t, payload, decrypted, `decrypt messages match`)
	gotapu, ok := msg.ProtectedHeaders().AgreementPartyUInfo()
	require.True(t, ok, `apu should be present`)
	require.Equal(t, apu, gotapu, `apu should match`)

	gotapv, ok := msg.ProtectedHeaders().AgreementPartyVInfo()
	require.True(t, ok, `apv should be present`)
	require.Equal(t, apv, gotapv, `apv should match`)
}

func TestGH840(t *testing.T) {
	// Go 1.19+ panics if elliptic curve operations are called against
	// a point that's _NOT_ on the curve. defaultParseKey calls Validate()
	// on the imported key so an untrusted JWK with an off-curve point is
	// rejected at the trust boundary — no bad key ever reaches jwe.Encrypt.
	untrustedJWK := []byte(`{
		"kty": "EC",
		"crv": "P-256",
		"x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqx7D4",
		"y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		"d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE"
	}`)

	_, err := jwk.ParseKey(untrustedJWK)
	require.Error(t, err, `jwk.ParseKey must reject an off-curve ECDSA JWK`)
}

type dummyKeyEncrypterDecrypter struct {
	key []byte
}

func (kd *dummyKeyEncrypterDecrypter) DecryptKey(_ jwa.KeyEncryptionAlgorithm, cek []byte, _ jwe.Recipient, _ *jwe.Message) ([]byte, error) {
	return bytes.TrimSuffix(cek, kd.key), nil
}

func (kd *dummyKeyEncrypterDecrypter) Algorithm() jwa.KeyEncryptionAlgorithm {
	return jwa.A128GCMKW()
}

func (kd *dummyKeyEncrypterDecrypter) EncryptKey(key []byte) ([]byte, error) {
	return append(key, kd.key...), nil
}

var _ jwe.KeyEncrypter = (*dummyKeyEncrypterDecrypter)(nil)

func TestGH924(t *testing.T) {
	sharedKey := []byte("abra-kadabra")

	ked := &dummyKeyEncrypterDecrypter{key: sharedKey}

	payload := []byte("Lorem Ipsum")
	encrypted, err := jwe.Encrypt(
		payload,
		jwe.WithJSON(),
		jwe.WithKey(jwa.A128GCMKW(), ked),
		jwe.WithContentEncryption(jwa.A128GCM()),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	var msg jwe.Message
	decrypted, err := jwe.Decrypt(
		encrypted,
		jwe.WithKey(jwa.A128GCMKW(), ked),
		jwe.WithMessage(&msg),
	)
	require.NoError(t, err, `jwe.Decrypt should succeed`)
	require.Equal(t, payload, decrypted, `decrypt messages match`)
}

func TestDecryptRejectsNonStringAESGCMKWHeaders(t *testing.T) {
	sharedKey := []byte("0123456789abcdef")
	payload := []byte("Lorem Ipsum")

	encrypted, err := jwe.Encrypt(
		payload,
		jwe.WithJSON(),
		jwe.WithKey(jwa.A128GCMKW(), sharedKey),
		jwe.WithContentEncryption(jwa.A128GCM()),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.A128GCMKW(), sharedKey))
	require.NoError(t, err, `baseline jwe.Decrypt should succeed`)
	require.Equal(t, payload, decrypted, `baseline plaintext should round-trip`)

	for _, field := range []string{jwe.InitializationVectorKey, jwe.TagKey} {
		t.Run(field, func(t *testing.T) {
			var parsed map[string]any
			require.NoError(t, json.Unmarshal(encrypted, &parsed), `freshly encrypted JWE should parse as JSON`)

			protectedB64, ok := parsed["protected"].(string)
			require.True(t, ok, `flattened JSON JWE should contain protected headers`)

			protectedJSON, err := base64.RawURLEncoding.DecodeString(protectedB64)
			require.NoError(t, err, `protected header should be base64url encoded`)

			var protected map[string]any
			require.NoError(t, json.Unmarshal(protectedJSON, &protected), `protected header should decode as JSON`)

			_, ok = protected[field]
			require.True(t, ok, `protected header should contain %q`, field)

			protected[field] = 1

			protectedJSON, err = json.Marshal(protected)
			require.NoError(t, err, `re-marshaling tampered protected header should succeed`)

			parsed["protected"] = base64.RawURLEncoding.EncodeToString(protectedJSON)

			tampered, err := json.Marshal(parsed)
			require.NoError(t, err, `re-marshaling tampered JWE should succeed`)

			_, err = jwe.Decrypt(tampered, jwe.WithKey(jwa.A128GCMKW(), sharedKey))
			require.Error(t, err, `jwe.Decrypt must reject non-string AES-GCM-KW headers`)
			require.Contains(t, err.Error(), field)
			require.Contains(t, err.Error(), `not a string`)
			require.NotContains(t, err.Error(), `GCM requires`)
		})
	}
}

func TestKeyEncrypterFuncAdapter(t *testing.T) {
	// KeyEncryptFunc / KeyDecryptFunc should round-trip a JWE using a
	// plain function on both sides, verifying that the adapters satisfy
	// the KeyEncrypter / KeyDecrypter interfaces end-to-end.
	sharedKey := []byte("abra-kadabra")

	enc := jwe.KeyEncryptFunc{
		Alg: jwa.A128GCMKW(),
		Encrypt: func(cek []byte) ([]byte, error) {
			return append(cek, sharedKey...), nil
		},
	}
	dec := jwe.KeyDecryptFunc(func(_ jwa.KeyEncryptionAlgorithm, cek []byte, _ jwe.Recipient, _ *jwe.Message) ([]byte, error) {
		return bytes.TrimSuffix(cek, sharedKey), nil
	})

	payload := []byte("Lorem Ipsum")
	encrypted, err := jwe.Encrypt(
		payload,
		jwe.WithJSON(),
		jwe.WithKey(jwa.A128GCMKW(), enc),
		jwe.WithContentEncryption(jwa.A128GCM()),
	)
	require.NoError(t, err)

	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.A128GCMKW(), dec))
	require.NoError(t, err)
	require.Equal(t, payload, decrypted)
}

// recordingKeyDecrypter captures the *Message passed by decryptCEK so
// tests can assert that HSM-style callers get access to protected headers.
type recordingKeyDecrypter struct {
	alg jwa.KeyEncryptionAlgorithm
	cek []byte
	got *jwe.Message
}

func (r *recordingKeyDecrypter) Algorithm() jwa.KeyEncryptionAlgorithm { return r.alg }
func (r *recordingKeyDecrypter) EncryptKey(_ []byte) ([]byte, error)   { return r.cek, nil }
func (r *recordingKeyDecrypter) DecryptKey(_ jwa.KeyEncryptionAlgorithm, _ []byte, _ jwe.Recipient, msg *jwe.Message) ([]byte, error) {
	r.got = msg
	return r.cek, nil
}

func TestKeyDecrypterReceivesMessage(t *testing.T) {
	// Regression: decryptCEK must thread the *Message through to
	// user-supplied KeyDecrypter implementations so HSM callers can see
	// protected-header fields (typ, cty, etc.) they were promised by the
	// interface doc.
	cek := make([]byte, 16)
	_, err := rand.Read(cek)
	require.NoError(t, err, `rand.Read should succeed`)

	kd := &recordingKeyDecrypter{alg: jwa.DIRECT(), cek: cek}

	hdrs := jwe.NewHeaders()
	require.NoError(t, hdrs.Set(jwe.TypeKey, "example+jwt"))

	encrypted, err := jwe.Encrypt(
		[]byte("Lorem Ipsum"),
		jwe.WithKey(jwa.DIRECT(), cek),
		jwe.WithContentEncryption(jwa.A128GCM()),
		jwe.WithProtectedHeaders(hdrs),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	_, err = jwe.Decrypt(encrypted, jwe.WithKey(jwa.DIRECT(), kd))
	require.NoError(t, err, `jwe.Decrypt should succeed`)

	require.NotNil(t, kd.got, `KeyDecrypter should receive a non-nil *Message`)
	typ, ok := kd.got.ProtectedHeaders().Type()
	require.True(t, ok, `protected 'typ' header should be visible`)
	require.Equal(t, "example+jwt", typ)
}

func TestGH1001(t *testing.T) {
	rawKey, err := jwxtest.GenerateRsaKey()
	require.NoError(t, err, `jwxtest.GenerateRsaKey should succeed`)

	encrypted, err := jwe.Encrypt([]byte("Lorem Ipsum"), jwe.WithKey(jwa.RSA_OAEP(), rawKey.PublicKey))
	require.NoError(t, err, `jwe.Encrypt should succeed`)
	var cek []byte
	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), rawKey), jwe.WithCEK(&cek))
	require.NoError(t, err, `jwe.Decrypt should succeed`)

	require.Equal(t, "Lorem Ipsum", string(decrypted), `decrypted message should match`)
	require.NotNil(t, cek, `cek should not be nil`)

	reEncrypted, err := jwe.EncryptStatic([]byte("Lorem Ipsum"), cek, jwe.WithKey(jwa.RSA_OAEP(), rawKey.PublicKey))
	require.NoError(t, err, `jwe.EncryptStatic should succeed`)

	// sanity. empty CEKs should be rejected
	_, err = jwe.EncryptStatic([]byte("Lorem Ipsum"), nil, jwe.WithKey(jwa.RSA_OAEP(), rawKey.PublicKey))
	require.Error(t, err, `jwe.Encryptstatic should fail with empty cek`)

	cek = []byte(nil)
	decrypted, err = jwe.Decrypt(reEncrypted, jwe.WithKey(jwa.RSA_OAEP(), rawKey), jwe.WithCEK(&cek))
	require.NoError(t, err, `jwe.Decrypt should succeed`)

	require.Equal(t, "Lorem Ipsum", string(decrypted), `decrypted message should match`)
	require.NotNil(t, cek, `cek should not be nil`)
}

func TestEncryptStaticCEKLength(t *testing.T) {
	makeCEK := func(size int) []byte {
		cek := make([]byte, size)
		for i := range cek {
			cek[i] = byte(i + 1)
		}
		return cek
	}

	t.Run("default content encryption is A256GCM", func(t *testing.T) {
		_, err := jwe.EncryptStatic(
			[]byte("Lorem Ipsum"),
			makeCEK(16),
			jwe.WithKey(jwa.RSA_OAEP(), &rsaPrivKey.PublicKey),
		)
		require.Error(t, err, `jwe.EncryptStatic should fail`)
		require.ErrorIs(t, err, jwe.EncryptError(), `error should be of type jwe.EncryptError`)
		require.ErrorContains(t, err, `content encryption key length 16 does not match enc "A256GCM" (expected 32 bytes)`)
	})

	t.Run("matching CEK lengths succeed for every supported enc", func(t *testing.T) {
		testcases := []struct {
			alg  jwa.ContentEncryptionAlgorithm
			size int
		}{
			{alg: jwa.A128GCM(), size: 16},
			{alg: jwa.A192GCM(), size: 24},
			{alg: jwa.A256GCM(), size: 32},
			{alg: jwa.A128CBC_HS256(), size: 32},
			{alg: jwa.A192CBC_HS384(), size: 48},
			{alg: jwa.A256CBC_HS512(), size: 64},
		}

		for _, tc := range testcases {
			t.Run(tc.alg.String(), func(t *testing.T) {
				payload := []byte("Lorem Ipsum")
				encrypted, err := jwe.EncryptStatic(
					payload,
					makeCEK(tc.size),
					jwe.WithKey(jwa.RSA_OAEP(), &rsaPrivKey.PublicKey),
					jwe.WithContentEncryption(tc.alg),
				)
				require.NoError(t, err, `jwe.EncryptStatic should succeed`)

				decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), &rsaPrivKey))
				require.NoError(t, err, `jwe.Decrypt should succeed`)
				require.Equal(t, payload, decrypted, `decrypted message should match`)
			})
		}
	})

	t.Run("mismatched CEK lengths fail clearly", func(t *testing.T) {
		testcases := []struct {
			name string
			alg  jwa.ContentEncryptionAlgorithm
			size int
			want string
		}{
			{
				name: "gcm",
				alg:  jwa.A128GCM(),
				size: 15,
				want: `content encryption key length 15 does not match enc "A128GCM" (expected 16 bytes)`,
			},
			{
				name: "cbc+hmac",
				alg:  jwa.A256CBC_HS512(),
				size: 32,
				want: `content encryption key length 32 does not match enc "A256CBC-HS512" (expected 64 bytes)`,
			},
		}

		for _, tc := range testcases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := jwe.EncryptStatic(
					[]byte("Lorem Ipsum"),
					makeCEK(tc.size),
					jwe.WithKey(jwa.RSA_OAEP(), &rsaPrivKey.PublicKey),
					jwe.WithContentEncryption(tc.alg),
				)
				require.Error(t, err, `jwe.EncryptStatic should fail`)
				require.ErrorIs(t, err, jwe.EncryptError(), `error should be of type jwe.EncryptError`)
				require.ErrorContains(t, err, tc.want)
			})
		}
	})

	t.Run("DIRECT validates the final CEK instead of the EncryptStatic input", func(t *testing.T) {
		sharedKey := bytes.Repeat([]byte{0x42}, 16)
		payload := []byte("Lorem Ipsum")

		encrypted, err := jwe.EncryptStatic(
			payload,
			makeCEK(1),
			jwe.WithKey(jwa.DIRECT(), sharedKey),
			jwe.WithContentEncryption(jwa.A128GCM()),
		)
		require.NoError(t, err, `jwe.EncryptStatic should succeed`)

		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.DIRECT(), sharedKey))
		require.NoError(t, err, `jwe.Decrypt should succeed`)
		require.Equal(t, payload, decrypted, `decrypted message should match`)
	})

	t.Run("DIRECT reports the final CEK length on mismatch", func(t *testing.T) {
		_, err := jwe.EncryptStatic(
			[]byte("Lorem Ipsum"),
			makeCEK(32),
			jwe.WithKey(jwa.DIRECT(), bytes.Repeat([]byte{0x24}, 16)),
			jwe.WithContentEncryption(jwa.A256GCM()),
		)
		require.Error(t, err, `jwe.EncryptStatic should fail`)
		require.ErrorIs(t, err, jwe.EncryptError(), `error should be of type jwe.EncryptError`)
		require.ErrorContains(t, err, `content encryption key length 16 does not match enc "A256GCM" (expected 32 bytes)`)
	})
}

func TestGHSA_7f9x_gw85_8grf(t *testing.T) {
	token := []byte("eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMjU2R0NNIiwicDJjIjoyMDAwMDAwMDAwLCJwMnMiOiJNNzczSnlmV2xlX2FsSXNrc0NOTU9BIn0=.S8B1kXdIR7BM6i_TaGsgqEOxU-1Sgdakp4mHq7UVhn-_REzOiGz2gg.gU_LfzhBXtQdwYjh.9QUIS-RWkLc.m9TudmzUoCzDhHsGGfzmCA")
	key, err := jwk.Import[jwk.Key]([]byte(`abcdefg`))
	require.NoError(t, err, `jwk.Import should succeed`)

	{
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		done := make(chan struct{})
		go func(t *testing.T, done chan struct{}) {
			_, err := jwe.Decrypt(token, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
			require.Error(t, err, `jwe.Decrypt should fail`)
			close(done)
		}(t, done)

		select {
		case <-done:
		case <-ctx.Done():
			require.Fail(t, "jwe.Decrypt should not block")
		}
	}

	// NOTE: HAS GLOBAL EFFECT
	// Should allow for timeout to occur
	jwe.Settings(jwe.WithMaxPBES2Count(math.MaxInt32))

	// put it back to normal after the test
	defer jwe.Settings(jwe.WithMaxPBES2Count(1_000_000))
	{
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		done := make(chan struct{})
		go func(done chan struct{}) {
			_, _ = jwe.Decrypt(token, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
			close(done)
		}(done)

		select {
		case <-done:
			require.Fail(t, "jwe.Decrypt should block")
		case <-ctx.Done():
			// timeout occurred as it should
		}
	}
}

func rewriteCompactPBES2Count(t *testing.T, token []byte, count any) []byte {
	t.Helper()

	segs := bytes.Split(token, []byte{'.'})
	require.Len(t, segs, 5, `compact JWE should have 5 segments`)

	protectedJSON, err := base64.RawURLEncoding.DecodeString(string(segs[0]))
	require.NoError(t, err, `protected header should decode`)

	var protected map[string]any
	require.NoError(t, json.Unmarshal(protectedJSON, &protected), `protected header should parse`)
	protected[jwe.CountKey] = count

	protectedJSON, err = json.Marshal(protected)
	require.NoError(t, err, `protected header should marshal`)

	segs[0] = []byte(base64.RawURLEncoding.EncodeToString(protectedJSON))
	return bytes.Join(segs, []byte{'.'})
}

func rewriteCompactPBES2Salt(t *testing.T, token []byte, salt []byte) []byte {
	t.Helper()

	segs := bytes.Split(token, []byte{'.'})
	require.Len(t, segs, 5, `compact JWE should have 5 segments`)

	protectedJSON, err := base64.RawURLEncoding.DecodeString(string(segs[0]))
	require.NoError(t, err, `protected header should decode`)

	var protected map[string]any
	require.NoError(t, json.Unmarshal(protectedJSON, &protected), `protected header should parse`)
	protected[jwe.SaltKey] = base64.RawURLEncoding.EncodeToString(salt)

	protectedJSON, err = json.Marshal(protected)
	require.NoError(t, err, `protected header should marshal`)

	segs[0] = []byte(base64.RawURLEncoding.EncodeToString(protectedJSON))
	return bytes.Join(segs, []byte{'.'})
}

func TestPBES2SaltFloor(t *testing.T) {
	// RFC 7518 §4.8.1.1 requires the p2s salt input to be at least 8
	// octets. This floor is a hard requirement and is not loosenable
	// via an option (unlike the p2c count floor).
	password := []byte(`supersecret`)
	key, err := jwk.Import[jwk.Key](password)
	require.NoError(t, err, `jwk.Import should succeed`)

	payload := []byte(`hello world`)
	encrypted, err := jwe.Encrypt(payload,
		jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	t.Run("conformant salt round-trips", func(t *testing.T) {
		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.NoError(t, err, `jwe.Decrypt should succeed with a conformant p2s`)
		require.Equal(t, payload, decrypted, `decrypted payload should match`)
	})

	t.Run("short salt is rejected by the floor check", func(t *testing.T) {
		// 4 octets is below the 8-octet minimum.
		tampered := rewriteCompactPBES2Salt(t, encrypted, []byte{1, 2, 3, 4})
		_, err := jwe.Decrypt(tampered, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.Error(t, err, `jwe.Decrypt should fail when p2s is below the floor`)
		// The floor check fires right after p2s decode, before key
		// derivation, so the error references the RFC floor specifically
		// rather than a generic downstream unwrap failure.
		require.Contains(t, err.Error(), `RFC 7518 §4.8.1.1`, `error should reference the salt floor`)
	})

	t.Run("empty salt is rejected by the floor check", func(t *testing.T) {
		tampered := rewriteCompactPBES2Salt(t, encrypted, []byte{})
		_, err := jwe.Decrypt(tampered, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.Error(t, err, `jwe.Decrypt should fail when p2s is empty`)
		require.Contains(t, err.Error(), `RFC 7518 §4.8.1.1`, `error should reference the salt floor`)
	})
}

func TestMinPBES2Count(t *testing.T) {
	// Encrypt with an explicit small p2c so the min-check assertions
	// don't depend on the (per-variant, six-digit) encrypt defaults.
	password := []byte(`supersecret`)
	key, err := jwk.Import[jwk.Key](password)
	require.NoError(t, err, `jwk.Import should succeed`)

	payload := []byte(`hello world`)
	encrypted, err := jwe.Encrypt(payload,
		jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
		jwe.WithPBES2Count(5000),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	t.Run("default min rejects nothing at p2c=5000", func(t *testing.T) {
		// Default min is 1000 — 5000 should pass.
		_, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.NoError(t, err, `jwe.Decrypt should succeed with default settings`)
	})

	t.Run("high min rejects low p2c", func(t *testing.T) {
		// NOTE: HAS GLOBAL EFFECT
		jwe.Settings(jwe.WithMinPBES2Count(20000))
		defer jwe.Settings(jwe.WithMinPBES2Count(1000))

		_, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.Error(t, err, `jwe.Decrypt should fail when p2c < min`)
	})

	t.Run("min of zero disables check", func(t *testing.T) {
		// NOTE: HAS GLOBAL EFFECT
		jwe.Settings(jwe.WithMinPBES2Count(0))
		defer jwe.Settings(jwe.WithMinPBES2Count(1000))

		_, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.NoError(t, err, `jwe.Decrypt should succeed when min is 0`)
	})
}

func TestPBES2CountPerCall(t *testing.T) {
	password := []byte(`supersecret`)
	key, err := jwk.Import[jwk.Key](password)
	require.NoError(t, err, `jwk.Import should succeed`)

	payload := []byte(`hello world`)
	// Encrypt with an explicit small p2c so the min/max per-call
	// assertions don't depend on the (per-variant, six-digit) defaults.
	encrypted, err := jwe.Encrypt(payload,
		jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
		jwe.WithPBES2Count(5000),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	t.Run("per-call max rejects high p2c", func(t *testing.T) {
		// p2c is 5000. Set per-call max to 100 — should fail.
		_, err := jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
			jwe.WithMaxPBES2Count(100),
		)
		require.Error(t, err, `jwe.Decrypt should fail when p2c exceeds per-call max`)
	})
	t.Run("per-call min rejects low p2c", func(t *testing.T) {
		// p2c is 5000. Set per-call min to 20000 — should fail.
		_, err := jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
			jwe.WithMinPBES2Count(20000),
		)
		require.Error(t, err, `jwe.Decrypt should fail when p2c is below per-call min`)
	})
	t.Run("per-call override does not affect global", func(t *testing.T) {
		// Use restrictive per-call setting, then verify default still works.
		_, err := jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
			jwe.WithMaxPBES2Count(100),
		)
		require.Error(t, err, `jwe.Decrypt should fail with restrictive per-call max`)

		// Without per-call override, should succeed with global defaults.
		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.NoError(t, err, `jwe.Decrypt should succeed with global defaults`)
		require.Equal(t, payload, decrypted, `decrypted payload should match`)
	})
}

func TestPBES2CountEncrypt(t *testing.T) {
	password := []byte(`supersecret`)
	key, err := jwk.Import[jwk.Key](password)
	require.NoError(t, err, `jwk.Import should succeed`)

	payload := []byte(`hello world`)

	t.Run("per-call WithPBES2Count reflected in p2c header and round-trips", func(t *testing.T) {
		encrypted, err := jwe.Encrypt(payload,
			jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
			jwe.WithPBES2Count(2000),
		)
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		msg, err := jwe.Parse(encrypted)
		require.NoError(t, err, `jwe.Parse should succeed`)
		p2cV, ok := msg.ProtectedHeaders().Field(jwe.CountKey)
		require.True(t, ok, `protected header should have p2c`)
		require.EqualValues(t, 2000, p2cV, `p2c should match WithPBES2Count value`)

		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.NoError(t, err, `jwe.Decrypt should succeed`)
		require.Equal(t, payload, decrypted, `decrypted payload should match`)
	})

	t.Run("per-call overrides Settings", func(t *testing.T) {
		// NOTE: HAS GLOBAL EFFECT
		jwe.Settings(jwe.WithPBES2Count(15000))
		defer jwe.Settings(jwe.WithPBES2Count(0)) // 0 restores per-variant defaults
		jwe.Settings(jwe.WithMaxPBES2Count(20000))
		defer jwe.Settings(jwe.WithMaxPBES2Count(1_000_000))

		encrypted, err := jwe.Encrypt(payload, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.NoError(t, err, `jwe.Encrypt should succeed`)
		msg, err := jwe.Parse(encrypted)
		require.NoError(t, err)
		p2cV, ok := msg.ProtectedHeaders().Field(jwe.CountKey)
		require.True(t, ok)
		require.EqualValues(t, 15000, p2cV, `p2c should match global setting`)

		encrypted2, err := jwe.Encrypt(payload,
			jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
			jwe.WithPBES2Count(3000),
		)
		require.NoError(t, err)
		msg2, err := jwe.Parse(encrypted2)
		require.NoError(t, err)
		p2c2V, ok := msg2.ProtectedHeaders().Field(jwe.CountKey)
		require.True(t, ok)
		require.EqualValues(t, 3000, p2c2V, `per-call WithPBES2Count should override global`)

		decrypted, err := jwe.Decrypt(encrypted2, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.NoError(t, err)
		require.Equal(t, payload, decrypted)
	})
}

func TestPBES2RejectsNonIntegerCount(t *testing.T) {
	password := []byte(`supersecret`)
	key, err := jwk.Import[jwk.Key](password)
	require.NoError(t, err, `jwk.Import should succeed`)

	encrypted, err := jwe.Encrypt(
		[]byte(`hello world`),
		jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
		jwe.WithPBES2Count(2000),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	tampered := rewriteCompactPBES2Count(t, encrypted, 1500.9)

	t.Run("default decoder rejects fractional count", func(t *testing.T) {
		_, err := jwe.Decrypt(tampered, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.Error(t, err, `jwe.Decrypt should fail`)
		require.Contains(t, err.Error(), `invalid 'p2c' value`)
		require.Contains(t, err.Error(), `not a positive integer`,
			`error should name the constraint`)
	})

	t.Run("UseNumber decoder rejects fractional count", func(t *testing.T) {
		json.SetUseNumber(true)
		defer json.SetUseNumber(false)

		_, err := jwe.Decrypt(tampered, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
		require.Error(t, err, `jwe.Decrypt should fail`)
		require.Contains(t, err.Error(), `invalid 'p2c' value`)
		require.Contains(t, err.Error(), `not a valid integer`,
			`UseNumber path should name the integer-parse failure`)
	})
}

// TestPBES2P2cBoundsErrors locks the error-wording contract that the
// max/min bound errors name the option, the offending value, and the
// configured bound — replacing the previous opaque
// "invalid 'p2c' value" string. Same site also moved from float-space
// to int64-space comparison so the cap is enforced exactly.
func TestPBES2P2cBoundsErrors(t *testing.T) {
	password := []byte(`supersecret`)
	key, err := jwk.Import[jwk.Key](password)
	require.NoError(t, err)

	encrypted, err := jwe.Encrypt(
		[]byte(`hello world`),
		jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
		jwe.WithPBES2Count(2000),
	)
	require.NoError(t, err)

	t.Run("error names the bound that was violated (max)", func(t *testing.T) {
		tampered := rewriteCompactPBES2Count(t, encrypted, 99999999)
		_, err := jwe.Decrypt(tampered,
			jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
			jwe.WithMaxPBES2Count(10000),
		)
		require.Error(t, err)
		require.Contains(t, err.Error(), `WithMaxPBES2Count`,
			`max-bound error must name the option`)
		require.Contains(t, err.Error(), `99999999`,
			`max-bound error must include the offending value`)
		require.Contains(t, err.Error(), `10000`,
			`max-bound error must include the cap`)
	})

	t.Run("error names the bound that was violated (min)", func(t *testing.T) {
		tampered := rewriteCompactPBES2Count(t, encrypted, 100)
		_, err := jwe.Decrypt(tampered,
			jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
			jwe.WithMinPBES2Count(1000),
		)
		require.Error(t, err)
		require.Contains(t, err.Error(), `WithMinPBES2Count`,
			`min-bound error must name the option`)
		require.Contains(t, err.Error(), `100`,
			`min-bound error must include the offending value`)
		require.Contains(t, err.Error(), `1000`,
			`min-bound error must include the floor`)
	})
}

// TestPBES2DefaultCountOWASP verifies that jwe.Encrypt without an explicit
// WithPBES2Count produces tokens with OWASP 2023 per-variant iteration
// counts, and that jwe.Decrypt accepts tokens at those counts under the
// default 1,000,000 cap. Regression for JWE-006/007.
func TestPBES2DefaultCountOWASP(t *testing.T) {
	password := []byte(`supersecret`)
	key, err := jwk.Import[jwk.Key](password)
	require.NoError(t, err, `jwk.Import should succeed`)
	payload := []byte(`hello world`)

	testcases := []struct {
		name     string
		alg      jwa.KeyEncryptionAlgorithm
		expected int
	}{
		{"HS256+A128KW", jwa.PBES2_HS256_A128KW(), 600000},
		{"HS384+A192KW", jwa.PBES2_HS384_A192KW(), 210000},
		{"HS512+A256KW", jwa.PBES2_HS512_A256KW(), 210000},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			encrypted, err := jwe.Encrypt(payload, jwe.WithKey(tc.alg, key))
			require.NoError(t, err, `jwe.Encrypt should succeed`)

			msg, err := jwe.Parse(encrypted)
			require.NoError(t, err, `jwe.Parse should succeed`)
			p2cV, ok := msg.ProtectedHeaders().Field(jwe.CountKey)
			require.True(t, ok, `protected header should have p2c`)
			require.EqualValues(t, tc.expected, p2cV,
				`p2c should match OWASP per-variant default`)

			// Default decrypt cap (1,000,000) must accept the default
			// encrypt count — the whole point of raising both.
			decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(tc.alg, key))
			require.NoError(t, err, `jwe.Decrypt should round-trip OWASP defaults`)
			require.Equal(t, payload, decrypted)
		})
	}
}

// TestPBES2MaxCountEnforced verifies the decrypt cap still rejects p2c
// values above the default 1,000,000 ceiling. Regression partner to
// TestPBES2DefaultCountOWASP: raising the cap must not remove it.
func TestPBES2MaxCountEnforced(t *testing.T) {
	password := []byte(`supersecret`)
	key, err := jwk.Import[jwk.Key](password)
	require.NoError(t, err, `jwk.Import should succeed`)

	// Craft a JWE header with p2c above the default cap. We do not
	// need the ciphertext to decrypt — the p2c range check happens
	// before PBKDF2 runs, so any syntactically valid token suffices.
	payload := []byte(`hello world`)
	encrypted, err := jwe.Encrypt(payload,
		jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
		jwe.WithPBES2Count(2000),
	)
	require.NoError(t, err)

	// Rewrite the protected header's p2c to 1,000,001 and decrypt.
	// Easier path: use a per-call WithMaxPBES2Count clamp to assert
	// the enforcement machinery is still wired, then hand-construct
	// the out-of-range case by bumping encrypt-side above the cap.
	_, err = jwe.Decrypt(encrypted,
		jwe.WithKey(jwa.PBES2_HS256_A128KW(), key),
		jwe.WithMaxPBES2Count(1000),
	)
	require.Error(t, err, `per-call cap of 1000 should reject p2c=2000`)

	// Verify the global default cap is 1,000,000 by encrypting with
	// exactly that count and confirming it round-trips, then
	// encrypting with 1,000,001 via the Settings backdoor and
	// confirming decrypt rejects it.
	jwe.Settings(jwe.WithPBES2Count(1_000_001))
	defer jwe.Settings(jwe.WithPBES2Count(0))
	encryptedOver, err := jwe.Encrypt(payload, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
	require.NoError(t, err, `jwe.Encrypt should not itself enforce the decrypt cap`)
	_, err = jwe.Decrypt(encryptedOver, jwe.WithKey(jwa.PBES2_HS256_A128KW(), key))
	require.Error(t, err, `default cap of 1,000,000 should reject p2c=1,000,001`)
}

// TestCEKNotExposedOnFailure pins the invariant that jwe.WithCEK() only
// writes to the caller's pointer after the content cipher has authenticated
// the message. Regression test for JWE-021: earlier v4 code wrote the CEK
// immediately after key unwrap, which leaked an unverified CEK on AEAD
// failure even though Decrypt returned an error.
func TestCEKNotExposedOnFailure(t *testing.T) {
	rawKey, err := jwxtest.GenerateRsaKey()
	require.NoError(t, err, `jwxtest.GenerateRsaKey should succeed`)

	payload := []byte(`hello world`)
	encrypted, err := jwe.Encrypt(payload, jwe.WithKey(jwa.RSA_OAEP(), rawKey.PublicKey))
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	t.Run("happy path writes CEK", func(t *testing.T) {
		var cek []byte
		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), rawKey), jwe.WithCEK(&cek))
		require.NoError(t, err, `jwe.Decrypt should succeed`)
		require.Equal(t, payload, decrypted)
		require.Len(t, cek, 32, `A256GCM CEK should be 32 bytes`)
	})

	t.Run("tampered tag must not populate CEK", func(t *testing.T) {
		// Compact form: header.enckey.iv.ciphertext.tag
		// Flip the last byte of the tag segment so that key unwrap still
		// succeeds but the content AEAD verification fails. Work in raw
		// base64url text — no need to base64-decode/re-encode.
		segs := bytes.Split(encrypted, []byte{'.'})
		require.Len(t, segs, 5, `compact JWE should have 5 segments`)
		require.NotEmpty(t, segs[4], `tag segment should not be empty`)
		tagged := make([]byte, len(segs[4]))
		copy(tagged, segs[4])
		// Flip the first base64url character of the tag. The first char
		// encodes high bits of the first tag byte, so the change is
		// guaranteed to alter the decoded tag (unlike the trailing char,
		// whose low bits are padding and may be discarded).
		if tagged[0] == 'A' {
			tagged[0] = 'B'
		} else {
			tagged[0] = 'A'
		}
		segs[4] = tagged
		tampered := bytes.Join(segs, []byte{'.'})
		require.NotEqual(t, string(encrypted), string(tampered), `tampering should change the bytes`)

		cek := []byte{0xAA, 0xBB, 0xCC} // sentinel — must NOT be overwritten
		_, err := jwe.Decrypt(tampered, jwe.WithKey(jwa.RSA_OAEP(), rawKey), jwe.WithCEK(&cek))
		require.Error(t, err, `jwe.Decrypt should fail on tampered tag`)
		require.Equal(t, []byte{0xAA, 0xBB, 0xCC}, cek, `WithCEK pointer must not be written on decrypt failure (JWE-021)`)
	})
}

func TestCBCBufferSize(t *testing.T) {
	// NOTE: This has GLOBAL EFFECT
	jwe.Settings(jwe.WithCBCBufferSize(1))
	defer jwe.Settings(jwe.WithCBCBufferSize(0))

	key, err := jwxtest.GenerateRsaJwk()
	require.NoError(t, err, `jwxtest.GenerateRsaJwk should succeed`)

	_, err = jwe.Encrypt([]byte("Lorem Ipsum"), jwe.WithContentEncryption(jwa.A128CBC_HS256()), jwe.WithKey(jwa.RSA_OAEP(), key))
	require.Error(t, err, `jwe.Encrypt should fail`)
}

// TestCBCBufferSizeDecrypt verifies that the AES-CBC buffer cap is also
// enforced on decryption, and that it does not apply to AES-GCM.
func TestCBCBufferSizeDecrypt(t *testing.T) {
	// NOTE: This has GLOBAL EFFECT
	setCap := func(t *testing.T, n int64) {
		t.Helper()
		jwe.Settings(jwe.WithCBCBufferSize(n))
		t.Cleanup(func() { jwe.Settings(jwe.WithCBCBufferSize(0)) })
	}

	plaintext := bytes.Repeat([]byte("x"), 4096)

	encrypt := func(t *testing.T, enc jwa.ContentEncryptionAlgorithm, key []byte) []byte {
		t.Helper()
		msg, err := jwe.Encrypt(plaintext, jwe.WithContentEncryption(enc), jwe.WithKey(jwa.DIRECT(), key))
		require.NoError(t, err, `jwe.Encrypt should succeed`)
		return msg
	}

	t.Run("CBC ciphertext over the cap is rejected", func(t *testing.T) {
		key := make([]byte, 32)
		msg := encrypt(t, jwa.A128CBC_HS256(), key)

		setCap(t, 1024)
		_, err := jwe.Decrypt(msg, jwe.WithKey(jwa.DIRECT(), key))
		require.Error(t, err, `jwe.Decrypt should fail`)
		require.ErrorContains(t, err, `buffer size limit`)
	})
	t.Run("CBC ciphertext under the cap is accepted", func(t *testing.T) {
		key := make([]byte, 32)
		msg := encrypt(t, jwa.A128CBC_HS256(), key)

		setCap(t, 1<<20)
		got, err := jwe.Decrypt(msg, jwe.WithKey(jwa.DIRECT(), key))
		require.NoError(t, err, `jwe.Decrypt should succeed`)
		require.Equal(t, plaintext, got)
	})
	t.Run("GCM is not affected by the CBC cap", func(t *testing.T) {
		key := make([]byte, 16)
		msg := encrypt(t, jwa.A128GCM(), key)

		setCap(t, 1024)
		got, err := jwe.Decrypt(msg, jwe.WithKey(jwa.DIRECT(), key))
		require.NoError(t, err, `jwe.Decrypt should succeed`)
		require.Equal(t, plaintext, got)
	})
}

func TestMaxDecompressBufferSize(t *testing.T) {
	// This payload size is intentionally set to a small value to avoid
	// causing problems for regular users and CI/CD systems. If you wish to
	// verify that root issue is fixed, you may want to try increasing the
	// payload size to a larger value.
	const payloadSize = 1 << 16

	privkey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, `rsa.GenerateKey should succeed`)

	pubkey := &privkey.PublicKey

	wrongPrivkey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, `rsa.GenerateKey should succeed`)
	wrongPubkey := &wrongPrivkey.PublicKey

	payload := strings.Repeat("x", payloadSize)

	testcases := []struct {
		Name                  string
		GlobalMaxSize         int64
		PublicKey             *rsa.PublicKey
		Error                 bool
		ProcessDecryptOptions func([]jwe.DecryptOption) []jwe.DecryptOption
	}{
		// This should work, because we set the MaxSize to be large (==payload size)
		{
			Name:          "same as payload size",
			GlobalMaxSize: payloadSize,
			PublicKey:     pubkey,
		},
		// This should fail, because we set the GlobalMaxSize to be smaller than the payload size
		{
			Name:          "smaller than payload size",
			GlobalMaxSize: payloadSize - 1,
			PublicKey:     pubkey,
			Error:         true,
		},
		// This should fail, because the public key does not match the
		// private key used to decrypt the payload. In essence this way
		// we do NOT trigger the root cause of this issue, but we bail out early
		{
			Name:          "Wrong PublicKey",
			GlobalMaxSize: payloadSize,
			PublicKey:     wrongPubkey,
			Error:         true,
		},
		{
			Name:          "global=payloadSize-1, per-call=payloadSize",
			GlobalMaxSize: payloadSize - 1,
			PublicKey:     pubkey,
			ProcessDecryptOptions: func(options []jwe.DecryptOption) []jwe.DecryptOption {
				return append(options, jwe.WithMaxDecompressBufferSize(payloadSize))
			},
		},
		// This should be the last test case to put the value back to default :)
		{
			Name:          "Default 10MB globally",
			GlobalMaxSize: 10 * 1024 * 1024,
			PublicKey:     pubkey,
		},
	}
	for _, tc := range testcases {
		t.Run(tc.Name, func(t *testing.T) {
			jwe.Settings(jwe.WithMaxDecompressBufferSize(tc.GlobalMaxSize))

			encrypted, err := jwe.Encrypt([]byte(payload), jwe.WithKey(jwa.RSA_OAEP(), tc.PublicKey), jwe.WithContentEncryption(jwa.A128CBC_HS256()), jwe.WithCompress(jwa.Deflate()))

			require.NoError(t, err, `jwe.Encrypt should succeed`)

			decryptOptions := []jwe.DecryptOption{jwe.WithKey(jwa.RSA_OAEP(), privkey)}

			if fn := tc.ProcessDecryptOptions; fn != nil {
				decryptOptions = fn(decryptOptions)
			}
			_, err = jwe.Decrypt(encrypted, decryptOptions...)
			if tc.Error {
				require.Error(t, err, `jwe.Decrypt should fail`)
			} else {
				require.NoError(t, err, `jwe.Decrypt should succeed`)
			}
		})
	}
}

func TestEncrypt_fail(t *testing.T) {
	_, err := jwe.Encrypt([]byte("Lorem Ipsum"), jwe.WithKey(jwa.RSA_OAEP(), nil))
	require.Error(t, err, `jwe.Encrypt should fail`)
	require.ErrorIs(t, err, jwe.EncryptError(), `error should be of type jwe.EncryptError`)
}

func TestDecrypt_fail(t *testing.T) {
	t.Run("no key", func(t *testing.T) {
		_, err := jwe.Decrypt([]byte("Lorem Ipsum"), jwe.WithKey(jwa.RSA_OAEP(), nil))
		require.Error(t, err, `jwe.Decrypt should fail`)
		require.ErrorIs(t, err, jwe.DecryptError(), `error should be of type jwe.DecryptError`)
		require.NotErrorIs(t, err, jwe.RecipientError(), `error should NOT be of type jwe.RecipientError`)
	})
	t.Run("wrong key", func(t *testing.T) {
		privkey, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err, `jwxtest.GenerateRsaJwk should succeed`)

		encrypted, err := jwe.Encrypt([]byte("Lorem Ipsum"), jwe.WithKey(jwa.RSA_OAEP(), privkey))
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		wrongPrivkey, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err, `jwxtest.GenerateRsaJwk should succeed`)

		_, err = jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), wrongPrivkey))
		require.Error(t, err, `jwe.Decrypt should fail`)
		require.ErrorIs(t, err, jwe.DecryptError(), `error should be of type jwe.DecryptError`)
		require.ErrorIs(t, err, jwe.RecipientError(), `error should be of type jwe.RecipientError`)
	})
	t.Run("malformed JSON", func(t *testing.T) {
		privkey, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err, `jwxtest.GenerateRsaJwk should succeed`)

		encrypted, err := jwe.Encrypt([]byte("Lorem Ipsum"), jwe.WithKey(jwa.RSA_OAEP(), privkey))
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		encrypted = encrypted[1:]
		_, err = jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), privkey))
		require.Error(t, err, `jwe.Decrypt should fail`)
		require.ErrorIs(t, err, jwe.DecryptError(), `error should be of type jwe.DecryptError`)
		require.ErrorIs(t, err, jwe.ParseError(), `error should be of type jwe.ParseError`)
	})
	t.Run("multiple keys all fail with different reasons", func(t *testing.T) {
		// Encrypt with RSA-OAEP, then attempt decrypt with several keys that
		// each fail for a different reason. The returned error chain must
		// surface every per-key failure, not just the last one.
		privkey, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err, `jwxtest.GenerateRsaJwk should succeed`)

		encrypted, err := jwe.Encrypt([]byte("Lorem Ipsum"), jwe.WithKey(jwa.RSA_OAEP(), privkey))
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		// Key 1: correct alg (RSA-OAEP), but a different RSA key → CEK decrypt fails.
		wrongRSAKey, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err, `jwxtest.GenerateRsaJwk should succeed`)

		// Key 2: RSA-OAEP-256 alg, but the protected header says RSA-OAEP → alg mismatch.
		anotherRSAKey, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err, `jwxtest.GenerateRsaJwk should succeed`)

		_, err = jwe.Decrypt(encrypted,
			jwe.WithKey(jwa.RSA_OAEP(), wrongRSAKey),
			jwe.WithKey(jwa.RSA_OAEP_256(), anotherRSAKey),
		)
		require.Error(t, err, `jwe.Decrypt should fail`)
		require.ErrorIs(t, err, jwe.DecryptError(), `error should be of type jwe.DecryptError`)
		require.ErrorIs(t, err, jwe.RecipientError(), `error should be of type jwe.RecipientError`)

		// Both per-key failure reasons must be present in the error chain,
		// not just the last one.
		msg := err.Error()
		require.Contains(t, msg, `failed to decrypt key`,
			`error should preserve the first (wrong-key) attempt failure`)
		require.Contains(t, msg, `algorithms do not match`,
			`error should preserve the second (alg-mismatch) attempt failure`)
		require.Contains(t, msg, `tried 2 keys`,
			`error should report that 2 keys were tried`)
		require.NotContains(t, msg, `last error =`,
			`error should no longer use the "last error =" framing`)
	})
}
func BenchmarkParseCompat(b *testing.B) {
	buf := []byte(`eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGdXKHzg.48V1_ALb6US04U3b.5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvSkQ`)

	for b.Loop() {
		_, err := jwe.Parse(buf)
		if err != nil {
			panic(err)
		}
	}
}

func TestGH1434(t *testing.T) {
	// Test if we can use ecdh.PrivateKey to encrypt and decrypt

	key, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err, `ecdh.P256().GenerateKey should succeed`)

	const payload = `hello, world!`
	encrypted, err := jwe.Encrypt([]byte(payload), jwe.WithKey(jwa.ECDH_ES_A256KW(), key))
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.ECDH_ES_A256KW(), key))
	require.NoError(t, err, `jwe.Decrypt should succeed`)
	require.Equal(t, []byte(payload), decrypted, `decrypted payload should match original payload`)
}

type GH1470JWEFlattened struct {
	Protected   string         `json:"protected,omitempty"`
	Unprotected map[string]any `json:"unprotected,omitempty"`
	Header      map[string]any `json:"header,omitempty"`
}

func TestGH1470(t *testing.T) {
	privkey, err := jwxtest.GenerateRsaJwk()
	require.NoError(t, err)

	pubkey, err := jwk.PublicKeyOf(privkey)
	require.NoError(t, err)

	const payload = "Lorem ipsum"

	t.Run("Flattened JSON serialization", func(t *testing.T) {
		// Per-recipient unprotected header includes kid
		recipientHeaders := jwe.NewHeaders()
		require.NoError(t, recipientHeaders.Set("kid", "recipient1"))

		recipient := jwe.WithKey(
			jwa.RSA_OAEP_256(),
			pubkey,
			jwe.WithPerRecipientHeaders(recipientHeaders),
		)

		options := []jwe.EncryptOption{jwe.WithJSON(), recipient}

		// Produce JSON Serialization (flattened for single recipient)
		encrypted, err := jwe.Encrypt([]byte(payload), options...)
		require.NoError(t, err)

		var object GH1470JWEFlattened
		require.NoError(t, json.Unmarshal(encrypted, &object), `json.Unmarshal should succeed`)

		protectedJSON, err := base64.RawURLEncoding.DecodeString(object.Protected)
		require.NoError(t, err)

		var protected map[string]any
		require.NoError(t, json.Unmarshal(protectedJSON, &protected))

		for _, key := range []string{"alg", "kid"} {
			// Fail if the same names appear in both places (violates RFC 7516 §7.2.1)
			if _, has := protected[key]; has {
				_, also := object.Header[key]
				require.False(t, also, `%q should NOT exist in per-recipient header`, key)
			}
		}
	})

	// one more test: we need to make sure what happens when we're using compact serialization
	t.Run("Compact serialization", func(t *testing.T) {
		for _, prh := range []bool{true, false} {
			var title string
			if prh {
				title = "per-recipient header is set"
			} else {
				title = "per-recipient header is NOT set"
			}

			t.Run(title, func(t *testing.T) {
				var options []jwe.EncryptOption
				if prh {
					hdr := jwe.NewHeaders()
					_ = hdr.Set(jwe.KeyIDKey, "recipient1")
					options = append(options, jwe.WithKey(
						jwa.RSA_OAEP_256(),
						pubkey,
						jwe.WithPerRecipientHeaders(hdr),
					))
				} else {
					options = append(options, jwe.WithKey(jwa.RSA_OAEP_256(), pubkey))
				}

				_, err := jwe.Encrypt([]byte(payload), options...)
				require.NoError(t, err, `jwe.Encrypt should succeed regardless`)
			})
		}
	})

	// Check for empty "`headers"`, for both parsing and serializing to
	// flattened JSON serialization
	t.Run("Make sure flattened JSON serialization does not contain `headers`", func(t *testing.T) {
		const payload = "Lorem ipsum"
		privkey, err := jwxtest.GenerateRsaKey()
		require.NoError(t, err, `jwxtest.GenerateRsaJwk should succeed`)

		encrypted, err := jwe.Encrypt([]byte(payload), jwe.WithJSON(), jwe.WithKey(jwa.RSA_OAEP_256(), privkey.PublicKey))
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		require.NotContains(t, string(encrypted), `"header":`, `flattened JSON serialization should NOT contain "header"`)
	})
	t.Run("Parse Without Header for Flatted Token", func(t *testing.T) {
		token := `{
    "ciphertext": "NR5BBCPc",
    "encrypted_key": "PENNLqJYzXYbKgiZCTe61Qhasls8wrqGQ7ytsvvm5_E6Yya79QyrtDaX_lYm2FitLPMkw4K-63NJf1Ltp9Ur-zZUJB2rQmGkhB4toBO-SkLSkSPhUr6lILKIFWrnbBjjy63g_Awfqb7tsWT1kD0rqO_xPhhN9s0xoHMpgFYY80QQxUBVYiADiu01H_o9tsh66Npch3HAI6t6bxUfVwyMjpWK7N6k74vc95l3-ZcAGxl6aeWAtUTD37bE5bVbvILfcb6HdK0Z81fmPcRe2o9W4wZ_SP2fEV67I-jrsx73rgL1a1c_9TB4vZX3XxppvBhwKHUBAksaq3aWQXr8gkWt-g",
    "iv": "TPrbYWe0oUeC9Eop",
    "protected": "eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoicmVjaXBpZW50MSJ9",
    "tag": "tOk33fmFy80qZVNyb22s0g"
}`

		_, err := jwe.Parse([]byte(token))
		require.NoError(t, err)
	})
}

func TestMaxRecipients(t *testing.T) {
	privkey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, `rsa.GenerateKey should succeed`)

	pubkey := &privkey.PublicKey

	// Build a valid JWE with a single recipient, then modify the JSON
	// to duplicate recipients for testing limits.
	encrypted, err := jwe.Encrypt(
		[]byte("hello"),
		jwe.WithKey(jwa.RSA_OAEP(), pubkey),
		jwe.WithContentEncryption(jwa.A128CBC_HS256()),
		jwe.WithJSON(),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	// Parse the JSON to extract a recipient, then build a message with many recipients.
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(encrypted, &parsed))

	// The single-recipient JSON format uses "header" and "encrypted_key" at the top level.
	// Build a recipients array from this.
	singleRecipient := map[string]any{
		"encrypted_key": parsed["encrypted_key"],
	}
	if h, ok := parsed["header"]; ok {
		singleRecipient["header"] = h
	}

	makeMessage := func(n int) []byte {
		recipients := make([]any, n)
		for i := range recipients {
			recipients[i] = singleRecipient
		}

		msg := map[string]any{
			"protected":  parsed["protected"],
			"iv":         parsed["iv"],
			"ciphertext": parsed["ciphertext"],
			"tag":        parsed["tag"],
			"recipients": recipients,
		}

		buf, err := json.Marshal(msg)
		require.NoError(t, err)
		return buf
	}

	t.Run("parse rejects over global limit", func(t *testing.T) {
		// Default limit is 100
		msg := makeMessage(101)
		_, err := jwe.Parse(msg)
		require.Error(t, err, `jwe.Parse should fail with too many recipients`)
		require.Contains(t, err.Error(), `too many recipients`)
	})

	t.Run("parse accepts within global limit", func(t *testing.T) {
		msg := makeMessage(100)
		_, err := jwe.Parse(msg)
		require.NoError(t, err, `jwe.Parse should succeed within limit`)
	})

	t.Run("global settings override", func(t *testing.T) {
		jwe.Settings(jwe.WithMaxRecipients(5))
		defer jwe.Settings(jwe.WithMaxRecipients(100))

		msg := makeMessage(6)
		_, err := jwe.Parse(msg)
		require.Error(t, err, `jwe.Parse should fail with lowered limit`)
		require.Contains(t, err.Error(), `too many recipients`)

		msg = makeMessage(5)
		_, err = jwe.Parse(msg)
		require.NoError(t, err, `jwe.Parse should succeed at exactly the limit`)
	})

	t.Run("per-call decrypt override", func(t *testing.T) {
		// Set global limit low
		jwe.Settings(jwe.WithMaxRecipients(5))
		defer jwe.Settings(jwe.WithMaxRecipients(100))

		msg := makeMessage(10)

		// Should fail with global limit
		_, err := jwe.Decrypt(msg, jwe.WithKey(jwa.RSA_OAEP(), privkey))
		require.Error(t, err, `jwe.Decrypt should fail with global limit of 5`)

		// Should succeed with per-call override
		_, err = jwe.Decrypt(msg, jwe.WithKey(jwa.RSA_OAEP(), privkey), jwe.WithMaxRecipients(10))
		require.NoError(t, err, `jwe.Decrypt should succeed with per-call limit of 10`)
	})

	t.Run("limit applies before recipients are decoded", func(t *testing.T) {
		// The second recipient is malformed. Reporting the limit instead of the
		// decode error shows that no recipient was decoded.
		msg := makeMessage(101)
		var raw map[string]any
		require.NoError(t, json.Unmarshal(msg, &raw))
		recipients, ok := raw["recipients"].([]any)
		require.True(t, ok)
		recipients[1] = map[string]any{"header": map[string]any{"epk": "not a key"}}
		over, err := json.Marshal(raw)
		require.NoError(t, err)

		raw["recipients"] = recipients[:100]
		within, err := json.Marshal(raw)
		require.NoError(t, err)

		parsers := map[string]func([]byte) error{
			"Parse": func(buf []byte) error {
				_, err := jwe.Parse(buf)
				return err
			},
			"ParseString": func(buf []byte) error {
				_, err := jwe.ParseString(string(buf))
				return err
			},
			"ParseReader": func(buf []byte) error {
				_, err := jwe.ParseReader(bytes.NewReader(buf))
				return err
			},
			"Decrypt": func(buf []byte) error {
				_, err := jwe.Decrypt(buf, jwe.WithKey(jwa.RSA_OAEP(), privkey))
				return err
			},
			"json.Unmarshal": func(buf []byte) error {
				return json.Unmarshal(buf, jwe.NewMessage())
			},
		}
		for name, parse := range parsers {
			t.Run(name, func(t *testing.T) {
				err := parse(over)
				require.ErrorContains(t, err, `too many recipients in JWE message (101 > 100)`)
				if name != "json.Unmarshal" {
					require.ErrorIs(t, err, jwe.ParseError())
				}

				err = parse(within)
				require.ErrorContains(t, err, `failed to decode recipient at index 1`)
			})
		}
	})

	t.Run("limit applies before protected header is decoded", func(t *testing.T) {
		msg := []byte(`{"protected":"!!","iv":"AA","ciphertext":"AA","tag":"AA","recipients":[{}` + strings.Repeat(`,{}`, 100) + `]}`)
		_, err := jwe.Parse(msg)
		require.ErrorContains(t, err, `too many recipients in JWE message (101 > 100)`)
	})

	t.Run("json.Unmarshal follows global limit", func(t *testing.T) {
		require.NoError(t, json.Unmarshal(makeMessage(100), jwe.NewMessage()))

		defer jwe.Settings(jwe.WithMaxRecipients(100))
		for _, limit := range []int{101, 0, -1} {
			jwe.Settings(jwe.WithMaxRecipients(limit))
			require.NoError(t, json.Unmarshal(makeMessage(101), jwe.NewMessage()), `limit %d should accept 101 recipients`, limit)
		}
	})

	t.Run("per-call decrypt limits", func(t *testing.T) {
		for _, tc := range []struct {
			recipients int
			limit      int
			rejected   bool
		}{
			{recipients: 3, limit: 2, rejected: true},
			{recipients: 2, limit: 2},
			{recipients: 101, limit: 101},
			{recipients: 102, limit: 101, rejected: true},
			{recipients: 101, limit: 0},
			{recipients: 101, limit: -1},
		} {
			t.Run(fmt.Sprintf("%d recipients with limit %d", tc.recipients, tc.limit), func(t *testing.T) {
				_, err := jwe.Decrypt(makeMessage(tc.recipients), jwe.WithKey(jwa.RSA_OAEP(), privkey), jwe.WithMaxRecipients(tc.limit))
				if tc.rejected {
					require.ErrorContains(t, err, fmt.Sprintf(`too many recipients in JWE message (%d > %d)`, tc.recipients, tc.limit))
					return
				}
				require.NoError(t, err)
			})
		}
	})

	t.Run("per-call limit does not stay on WithMessage", func(t *testing.T) {
		for _, limit := range []int{2, 0} {
			t.Run(fmt.Sprintf("limit %d", limit), func(t *testing.T) {
				m := jwe.NewMessage()
				_, err := jwe.Decrypt(makeMessage(1), jwe.WithKey(jwa.RSA_OAEP(), privkey), jwe.WithMaxRecipients(limit), jwe.WithMessage(m))
				require.NoError(t, err)

				require.NoError(t, json.Unmarshal(makeMessage(3), m))
				require.ErrorContains(t, json.Unmarshal(makeMessage(101), m), `too many recipients in JWE message (101 > 100)`)
			})
		}
	})

	t.Run("flattened message ignores recipients array", func(t *testing.T) {
		var raw map[string]any
		require.NoError(t, json.Unmarshal(makeMessage(101), &raw))
		raw["encrypted_key"] = parsed["encrypted_key"]
		msg, err := json.Marshal(raw)
		require.NoError(t, err)

		m, err := jwe.Parse(msg)
		require.NoError(t, err)
		require.Len(t, m.Recipients(), 1)

		_, err = jwe.Decrypt(msg, jwe.WithKey(jwa.RSA_OAEP(), privkey))
		require.NoError(t, err)
	})

	t.Run("rejected message allocates less than a decoded one", func(t *testing.T) {
		msg := []byte(`{"protected":"e30","iv":"AA","ciphertext":"AA","tag":"AA","recipients":[{}` + strings.Repeat(`,{}`, 1999) + `]}`)
		jwe.Settings(jwe.WithMaxRecipients(2))
		defer jwe.Settings(jwe.WithMaxRecipients(100))
		capped := testing.AllocsPerRun(3, func() { _, _ = jwe.Parse(msg) })
		jwe.Settings(jwe.WithMaxRecipients(0))
		uncapped := testing.AllocsPerRun(3, func() { _, _ = jwe.Parse(msg) })
		t.Logf("jwe.Parse allocations: capped=%.0f uncapped=%.0f", capped, uncapped)
		require.Less(t, capped, uncapped/2)

		capped = testing.AllocsPerRun(3, func() {
			_, _ = jwe.Decrypt(msg, jwe.WithKey(jwa.RSA_OAEP(), privkey), jwe.WithMaxRecipients(2))
		})
		require.Less(t, capped, uncapped/2)
	})
}

// TestDecryptRejectsDuplicateSharedHeader checks that a shared header
// cannot repeat a protected name.
func TestDecryptRejectsDuplicateSharedHeader(t *testing.T) {
	privkey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, `rsa.GenerateKey should succeed`)

	const payload = `lorem ipsum dolor sit amet`
	encrypted, err := jwe.Encrypt(
		[]byte(payload),
		jwe.WithKey(jwa.RSA_OAEP(), &privkey.PublicKey),
		jwe.WithContentEncryption(jwa.A128GCM()),
		jwe.WithJSON(),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), privkey))
	require.NoError(t, err, `baseline jwe.Decrypt should succeed`)
	require.Equal(t, []byte(payload), decrypted, `baseline plaintext should round-trip`)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(encrypted, &parsed), `freshly encrypted JWE should parse as JSON`)
	// Add an algorithm in the shared header that duplicates the protected name.
	parsed["unprotected"] = map[string]any{
		"alg": jwa.RSA1_5().String(),
	}
	// Leave only the protected and shared header locations.
	delete(parsed, "header")

	tampered, err := json.Marshal(parsed)
	require.NoError(t, err, `re-marshaling tampered JWE should succeed`)

	_, err = jwe.Decrypt(tampered, jwe.WithKey(jwa.RSA_OAEP(), privkey))
	require.Error(t, err, `jwe.Decrypt must reject duplicate headers`)
}

// TestDecryptRejectsAlgConflictBetweenProtectedAndPerRecipient pins
// RFC 7516 §7.2.1's header-disjointness requirement for the
// algorithm-confusion case: when the integrity-protected `alg` and
// the per-recipient (unprotected) `alg` declare DIFFERENT values, the
// recipient's alg-match loop would silently break on whichever it sees
// first. An on-path attacker who rewrites the per-recipient header
// can therefore steer dispatch even though the integrity-protected
// header says something else. Decrypt must reject the message rather
// than pick a winner.
//
// Compact JWE has only the protected header on the wire; its synthetic
// recipient projection does not count as another header location.
func TestDecryptRejectsAlgConflictBetweenProtectedAndPerRecipient(t *testing.T) {
	privkey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, `rsa.GenerateKey should succeed`)

	const payload = `lorem ipsum dolor sit amet`
	encrypted, err := jwe.Encrypt(
		[]byte(payload),
		jwe.WithKey(jwa.RSA_OAEP(), &privkey.PublicKey),
		jwe.WithContentEncryption(jwa.A128GCM()),
		jwe.WithJSON(),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	// Sanity: the freshly produced JWE decrypts.
	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA_OAEP(), privkey))
	require.NoError(t, err, `baseline jwe.Decrypt should succeed`)
	require.Equal(t, []byte(payload), decrypted, `baseline plaintext should round-trip`)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(encrypted, &parsed))

	// Inject a conflicting per-recipient `alg`. The integrity-protected
	// header still claims RSA-OAEP; the per-recipient location now says
	// RSA1_5. With the alg-match loop walking per-recipient first, the
	// caller's WithKey(RSA-OAEP) would clash with the per-recipient
	// claim and surface as AlgorithmMismatchError. The disjointness
	// check fires earlier and surfaces the conflict directly so the
	// caller sees "this JWE is malformed" instead of "your alg is
	// wrong."
	parsed["header"] = map[string]any{
		"alg": jwa.RSA1_5().String(),
	}

	tampered, err := json.Marshal(parsed)
	require.NoError(t, err)

	_, err = jwe.Decrypt(tampered, jwe.WithKey(jwa.RSA_OAEP(), privkey))
	require.Error(t, err, `Decrypt must reject a JWE whose alg differs between protected and per-recipient headers`)
	require.ErrorIs(t, err, jwe.DecryptError())
	require.Contains(t, err.Error(), `header parameter "alg"`, `error should name the conflict`)
}

// TestDecryptKeySetSourcesAlgFromProtectedHeader pins that
// keySetProvider.selectKey, when the JWK has no "alg" of its own and
// jwe.WithInferAlgorithmFromKey(true) is given, sources alg from the message — but the disjointness
// guarantee enforced elsewhere means the per-recipient header cannot
// silently shadow a protected-header alg. A legitimate multi-recipient
// JWE that carries alg only in the per-recipient header still
// decrypts.
func TestDecryptKeySetSourcesAlgFromProtectedHeader(t *testing.T) {
	privkey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, `rsa.GenerateKey should succeed`)

	const payload = `lorem ipsum dolor sit amet`
	encrypted, err := jwe.Encrypt(
		[]byte(payload),
		jwe.WithKey(jwa.RSA_OAEP(), &privkey.PublicKey),
		jwe.WithContentEncryption(jwa.A128GCM()),
		jwe.WithJSON(),
	)
	require.NoError(t, err, `jwe.Encrypt should succeed`)

	// Use a JWK with no `alg` field to exercise selectKey's fallback.
	jwkPriv, err := jwk.Import[jwk.Key](privkey)
	require.NoError(t, err)
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(jwkPriv))

	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKeySet(set, jwe.WithRequireKid(false), jwe.WithInferAlgorithmFromKey(true)))
	require.NoError(t, err, `Decrypt must succeed when JWK has no alg and message carries alg in protected header`)
	require.Equal(t, []byte(payload), decrypted)
}

// TestDecryptSubstepTypedErrors pins the contract that
// jwe.decryptContent surfaces programmatically distinguishable errors
// for its well-known substep failures. Callers should be able to match
// these with errors.Is / errors.AsType without falling back to
// substring checks on the error message.
func TestDecryptSubstepTypedErrors(t *testing.T) {
	t.Run("MissingContentEncryptionError when enc is absent from protected header", func(t *testing.T) {
		privkey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err, `rsa.GenerateKey should succeed`)

		const payload = `lorem ipsum`
		encrypted, err := jwe.Encrypt(
			[]byte(payload),
			jwe.WithKey(jwa.RSA_OAEP(), &privkey.PublicKey),
			jwe.WithContentEncryption(jwa.A128GCM()),
			jwe.WithJSON(),
		)
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		var parsed map[string]any
		require.NoError(t, json.Unmarshal(encrypted, &parsed), `freshly encrypted JWE should parse as JSON`)

		// Strip "enc" from the base64url-encoded protected header and
		// re-encode. The AEAD tag will no longer verify, but that never
		// matters because decryptContent checks for "enc" in the
		// protected header BEFORE any AEAD work happens.
		protectedEncoded, ok := parsed["protected"].(string)
		require.True(t, ok, `protected header should be a string`)
		protectedBytes, err := base64.RawURLEncoding.DecodeString(protectedEncoded)
		require.NoError(t, err, `protected header should decode as base64url`)
		var protectedJSON map[string]any
		require.NoError(t, json.Unmarshal(protectedBytes, &protectedJSON), `protected header should parse as JSON`)
		delete(protectedJSON, "enc")
		newProtected, err := json.Marshal(protectedJSON)
		require.NoError(t, err, `re-marshaling protected header should succeed`)
		parsed["protected"] = base64.RawURLEncoding.EncodeToString(newProtected)

		tampered, err := json.Marshal(parsed)
		require.NoError(t, err, `re-marshaling tampered JWE should succeed`)

		_, err = jwe.Decrypt(tampered, jwe.WithKey(jwa.RSA_OAEP(), privkey))
		require.Error(t, err, `jwe.Decrypt should fail when "enc" is missing`)
		require.ErrorIs(t, err, jwe.DecryptError(), `error should wrap jwe.DecryptError`)
		require.ErrorIs(t, err, jwe.MissingContentEncryptionError{}, `error should be programmatically matchable as jwe.MissingContentEncryptionError`)
	})

	t.Run("AlgorithmMismatchError when message alg differs from key alg", func(t *testing.T) {
		privkey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err, `rsa.GenerateKey should succeed`)

		const payload = `lorem ipsum`
		encrypted, err := jwe.Encrypt(
			[]byte(payload),
			jwe.WithKey(jwa.RSA_OAEP(), &privkey.PublicKey),
			jwe.WithContentEncryption(jwa.A128GCM()),
			jwe.WithJSON(),
		)
		require.NoError(t, err, `jwe.Encrypt should succeed`)

		var parsed map[string]any
		require.NoError(t, json.Unmarshal(encrypted, &parsed), `freshly encrypted JWE should parse as JSON`)

		// Change only the protected alg so no header names overlap.
		protectedRaw, err := base64.RawURLEncoding.DecodeString(parsed["protected"].(string))
		require.NoError(t, err)
		var protectedMap map[string]any
		require.NoError(t, json.Unmarshal(protectedRaw, &protectedMap))
		protectedMap["alg"] = jwa.RSA1_5().String()
		newProtected, err := json.Marshal(protectedMap)
		require.NoError(t, err)
		parsed["protected"] = base64.RawURLEncoding.EncodeToString(newProtected)
		delete(parsed, "header")

		tampered, err := json.Marshal(parsed)
		require.NoError(t, err, `re-marshaling tampered JWE should succeed`)

		_, err = jwe.Decrypt(tampered, jwe.WithKey(jwa.RSA_OAEP(), privkey))
		require.Error(t, err, `jwe.Decrypt should fail when message alg differs from the caller's key alg`)
		require.ErrorIs(t, err, jwe.DecryptError(), `error should wrap jwe.DecryptError`)
		require.ErrorIs(t, err, jwe.AlgorithmMismatchError{}, `error should be programmatically matchable as jwe.AlgorithmMismatchError`)

		mismatch, ok := errors.AsType[jwe.AlgorithmMismatchError](err)
		require.True(t, ok, `errors.AsType should extract jwe.AlgorithmMismatchError`)
		require.Equal(t, jwa.RSA_OAEP(), mismatch.Expected, `Expected should be the caller's key algorithm`)
		require.Equal(t, jwa.RSA1_5(), mismatch.Got, `Got should be the message-declared algorithm`)
	})
}

func TestDecryptKeyProviderFallback(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 32)
	payload := []byte("provider fallback")
	encrypted, err := jwe.Encrypt(payload, jwe.WithKey(jwa.DIRECT(), key), jwe.WithContentEncryption(jwa.A256GCM()))
	require.NoError(t, err)
	providerErr := errors.New("key lookup failed")
	failing := jwe.KeyProviderFunc(func(context.Context, jwe.KeySink, jwe.Recipient, *jwe.Message) error {
		return providerErr
	})

	for _, tc := range []struct {
		name   string
		option jwe.DecryptOption
	}{
		{"failing provider before a valid key", jwe.WithKeyProvider(failing)},
		{"empty key set before a valid key", jwe.WithKeySet(jwk.NewSet())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			decrypted, err := jwe.Decrypt(encrypted, tc.option, jwe.WithKey(jwa.DIRECT(), key))
			require.NoError(t, err)
			require.Equal(t, payload, decrypted)
		})
	}

	t.Run("provider error is kept when no key works", func(t *testing.T) {
		t.Parallel()
		var secondCalled bool
		wrongKey := jwe.KeyProviderFunc(func(_ context.Context, sink jwe.KeySink, _ jwe.Recipient, _ *jwe.Message) error {
			secondCalled = true
			sink.Key(jwa.DIRECT(), bytes.Repeat([]byte{2}, 32))
			return nil
		})
		_, err := jwe.Decrypt(encrypted, jwe.WithKeyProvider(failing), jwe.WithKeyProvider(wrongKey))
		require.ErrorIs(t, err, providerErr)
		require.ErrorIs(t, err, jwe.DecryptError())
		require.True(t, secondCalled, "the provider after the failing one must still run")
	})
}

func TestDecryptProviderFallbackHonorsCancellation(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 32)
	encrypted, err := jwe.Encrypt([]byte("payload"), jwe.WithKey(jwa.DIRECT(), key))
	require.NoError(t, err)

	t.Run("cancellation stops later providers", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := jwe.KeyProviderFunc(func(context.Context, jwe.KeySink, jwe.Recipient, *jwe.Message) error {
			cancel()
			return errors.New("provider canceled the request")
		})
		var secondCalled bool
		second := jwe.KeyProviderFunc(func(context.Context, jwe.KeySink, jwe.Recipient, *jwe.Message) error {
			secondCalled = true
			return nil
		})
		_, err := jwe.Decrypt(encrypted, jwe.WithContext(ctx), jwe.WithKeyProvider(first), jwe.WithKeyProvider(second))
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, secondCalled)
	})

	t.Run("cancellation by the last provider is reported", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		provider := jwe.KeyProviderFunc(func(context.Context, jwe.KeySink, jwe.Recipient, *jwe.Message) error {
			cancel()
			return errors.New("last provider canceled the request")
		})
		_, err := jwe.Decrypt(encrypted, jwe.WithContext(ctx), jwe.WithKeyProvider(provider))
		require.ErrorIs(t, err, context.Canceled)
	})
}

// TestDecryptHonorsContextCancellation locks the contract that
// jwe.Decrypt observes ctx cancellation between iterations of its
// outer loops. The slow-path verifier was patched the same way for
// jws.Verify; jwe was the asymmetric counterpart. Default config
// bounds the worst case (MaxRecipients=100, requireKid=true), but
// under explicit opt-in (large keyset + WithRequireKid(false)) the
// fan-out can run hundreds of CEK-unwrap attempts after the
// caller's deadline fires unless the loops check ctx.Err().
func TestDecryptHonorsContextCancellation(t *testing.T) {
	payload := []byte("hello world")

	// Encrypt under one key; the keyset below contains different
	// keys so every decrypt attempt fails (we want the loop busy
	// when ctx fires).
	encryptKey, err := jwxtest.GenerateRsaJwk()
	require.NoError(t, err)
	encryptPub, err := jwk.PublicKeyOf(encryptKey)
	require.NoError(t, err)
	encrypted, err := jwe.Encrypt(payload, jwe.WithKey(jwa.RSA_OAEP(), encryptPub))
	require.NoError(t, err)

	// Build a JWKS large enough that without ctx checks the loop
	// would burn through every key.
	set := jwk.NewSet()
	for range 10 {
		k, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err)
		require.NoError(t, k.Set(jwk.AlgorithmKey, jwa.RSA_OAEP()))
		require.NoError(t, set.AddKey(k))
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel() // pre-cancel so the very first iteration must observe it

	_, err = jwe.Decrypt(encrypted,
		jwe.WithContext(ctx),
		jwe.WithKeySet(set, jwe.WithRequireKid(false)),
	)
	require.Error(t, err, `Decrypt must observe a pre-cancelled ctx`)
	require.ErrorIs(t, err, context.Canceled,
		`cancellation must propagate as context.Canceled`)
}

// TestWithKeyValidatesAlgKeyShape locks the option-time alg-vs-key
// shape check on jwe.WithKey. Mismatched (alg, key) pairs that cannot
// succeed downstream produce a crisp `jwe.WithKey: ...` error at
// option-time instead of a deep nested error from the dispatcher's
// requireByteKey / keyconv gate.
func TestWithKeyValidatesAlgKeyShape(t *testing.T) {
	rsaKey, err := jwxtest.GenerateRsaJwk()
	require.NoError(t, err)
	rsaPub, err := jwk.PublicKeyOf(rsaKey)
	require.NoError(t, err)
	rawRSAPub, err := jwk.Export[*rsa.PublicKey](rsaPub)
	require.NoError(t, err)

	t.Run("rejects RSA-OAEP + []byte at option-time on Encrypt", func(t *testing.T) {
		_, err := jwe.Encrypt([]byte("payload"),
			jwe.WithKey(jwa.RSA_OAEP(), []byte("not-an-rsa-key")),
		)
		require.Error(t, err)
		require.Contains(t, err.Error(), `jwe.WithKey:`,
			`error must originate at the option boundary`)
		require.Contains(t, err.Error(), `requires an RSA key`,
			`error must name the family expected`)
	})

	t.Run("rejects A128KW + RSA key at option-time on Encrypt", func(t *testing.T) {
		_, err := jwe.Encrypt([]byte("payload"),
			jwe.WithKey(jwa.A128KW(), rawRSAPub),
		)
		require.Error(t, err)
		require.Contains(t, err.Error(), `jwe.WithKey:`)
		require.Contains(t, err.Error(), `requires a []byte key`)
	})

	t.Run("rejects ECDH-ES + []byte at option-time", func(t *testing.T) {
		_, err := jwe.Encrypt([]byte("payload"),
			jwe.WithKey(jwa.ECDH_ES(), []byte("not-an-ec-key")),
		)
		require.Error(t, err)
		require.Contains(t, err.Error(), `jwe.WithKey:`)
		require.Contains(t, err.Error(), `requires an ECDSA or ECDH key`)
	})

	t.Run("accepts jwk.Key wrapper (defers to dispatch)", func(t *testing.T) {
		// rsaPub wrapped as jwk.Key with RSA-OAEP — legitimate.
		encrypted, err := jwe.Encrypt([]byte("payload"),
			jwe.WithKey(jwa.RSA_OAEP(), rsaPub),
		)
		require.NoError(t, err)
		require.NotEmpty(t, encrypted)
	})

	t.Run("accepts symmetric byte key for AES-KW", func(t *testing.T) {
		_, err := jwe.Encrypt([]byte("payload"),
			jwe.WithKey(jwa.A128KW(), make([]byte, 16)),
		)
		require.NoError(t, err)
	})
}

// TestDecryptErrorBounded locks the contract that jwe.Decrypt's
// error message length is bounded by the joined-error cap, so a
// hostile JWE with many recipients × many keys cannot produce
// unbounded error text. Also asserts the redundant outer
// "jwe.Decrypt:" prefix has been dropped (only one copy in the
// final message).
func TestDecryptErrorBounded(t *testing.T) {
	payload := []byte("hello")

	encryptKey, err := jwxtest.GenerateRsaJwk()
	require.NoError(t, err)
	encryptPub, err := jwk.PublicKeyOf(encryptKey)
	require.NoError(t, err)
	encrypted, err := jwe.Encrypt(payload, jwe.WithKey(jwa.RSA_OAEP(), encryptPub))
	require.NoError(t, err)

	// 50 wrong keys → tryRecipient produces 50 attempt errors.
	set := jwk.NewSet()
	for range 50 {
		k, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err)
		require.NoError(t, k.Set(jwk.AlgorithmKey, jwa.RSA_OAEP()))
		require.NoError(t, set.AddKey(k))
	}

	_, err = jwe.Decrypt(encrypted,
		jwe.WithKeySet(set, jwe.WithRequireKid(false)),
	)
	require.Error(t, err)

	msg := err.Error()
	require.Contains(t, msg, `... and`,
		`error must include the "and N more" cap sentinel when constituents exceed the cap`)
	require.Contains(t, msg, `suppressed`,
		`cap sentinel must say "suppressed"`)
	require.Equal(t, 1, strings.Count(msg, `jwe.Decrypt: failed to decrypt any of the recipients`),
		`top-level "failed to decrypt any of the recipients" should appear exactly once (no double-wrap)`)
}

// TestKeySetProviderSurfacesPerKeyErrors locks the contract that
// keySetProvider.FetchKeys returns a useful error when no key in the
// set yielded a usable (alg, key) pair. Previously the per-key error
// from selectKey ("key %q in set has no 'alg' field...") was
// constructed but silently swallowed in the non-requireKid loop.
func TestKeySetProviderSurfacesPerKeyErrors(t *testing.T) {
	payload := []byte("hello")

	encryptKey, err := jwxtest.GenerateRsaJwk()
	require.NoError(t, err)
	encryptPub, err := jwk.PublicKeyOf(encryptKey)
	require.NoError(t, err)
	encrypted, err := jwe.Encrypt(payload, jwe.WithKey(jwa.RSA_OAEP(), encryptPub))
	require.NoError(t, err)

	// Build a keyset where every key lacks "alg" and the JWE's
	// recipient header has no "alg" either (it's only on the
	// protected header). With WithRequireKid(false) the loop walks
	// every key; selectKey rejects each one with the descriptive
	// error. After the fix, that error reaches the caller.
	set := jwk.NewSet()
	for range 3 {
		k, err := jwxtest.GenerateRsaJwk()
		require.NoError(t, err)
		// Test the use=sig filter path, which runs before "alg" is read.
		require.NoError(t, k.Set(jwk.KeyUsageKey, "sig"))
		require.NoError(t, set.AddKey(k))
	}

	_, err = jwe.Decrypt(encrypted,
		jwe.WithKeySet(set, jwe.WithRequireKid(false)),
	)
	require.Error(t, err, `Decrypt must fail when no key in the set is usable`)
	// The keyset error should appear in the joined error chain.
	// We don't pin the exact wording; we just check that something
	// from the keyset selection layer is reachable.
	require.Contains(t, err.Error(), `failed to select`,
		`error must surface keyset selection failure when no key matched`)
}

func TestDisabledKeyAlgorithms(t *testing.T) {
	plaintext := []byte("Live long and prosper.")

	// Mint an RSA1_5 message with the algorithm allowed, then re-test decrypt
	// after the policy flips. Encryption must remain available before the
	// disable so the test can produce a real input.
	encrypted, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.RSA1_5(), &rsaPrivKey.PublicKey), jwe.WithContentEncryption(jwa.A128CBC_HS256()))
	require.NoError(t, err, `Encrypt with RSA1_5 should succeed before policy is set`)

	require.NoError(t, jwe.Settings(jwe.WithDisabledKeyAlgorithms(jwa.RSA1_5())), `Settings(WithDisabledKeyAlgorithms) should succeed`)
	t.Cleanup(func() {
		// Clear the disabled set so other tests that exercise RSA1_5 are
		// unaffected by leftover process-global state.
		_ = jwe.Settings(jwe.WithDisabledKeyAlgorithms())
	})

	t.Run("Decrypt rejects disabled alg before any crypto runs", func(t *testing.T) {
		_, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA1_5(), rsaPrivKey))
		require.Error(t, err, `Decrypt should reject a disabled key algorithm`)
		require.ErrorIs(t, err, jwe.DecryptError(), `error should wrap jwe.DecryptError`)
		require.Contains(t, err.Error(), `RSA1_5`, `error should name the disabled algorithm`)
		require.Contains(t, err.Error(), `disabled by jwe.WithDisabledKeyAlgorithms`, `error should explain why the alg was rejected`)
	})

	t.Run("Encrypt refuses to produce a disabled-alg recipient", func(t *testing.T) {
		_, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.RSA1_5(), &rsaPrivKey.PublicKey), jwe.WithContentEncryption(jwa.A128CBC_HS256()))
		require.Error(t, err, `Encrypt should refuse to produce a disabled-alg recipient`)
		require.Contains(t, err.Error(), `RSA1_5`, `error should name the disabled algorithm`)
		require.Contains(t, err.Error(), `disabled by jwe.WithDisabledKeyAlgorithms`, `error should explain why the alg was rejected`)
	})

	t.Run("Other algorithms remain usable", func(t *testing.T) {
		// RSA-OAEP is still allowed; round-trip must succeed even with
		// RSA1_5 disabled.
		ct, err := jwe.Encrypt(plaintext, jwe.WithKey(jwa.RSA_OAEP(), &rsaPrivKey.PublicKey))
		require.NoError(t, err, `Encrypt with RSA_OAEP should succeed`)
		got, err := jwe.Decrypt(ct, jwe.WithKey(jwa.RSA_OAEP(), rsaPrivKey))
		require.NoError(t, err, `Decrypt with RSA_OAEP should succeed`)
		require.Equal(t, plaintext, got, `RSA_OAEP round-trip should produce the original plaintext`)
	})

	t.Run("Empty list re-enables the algorithm", func(t *testing.T) {
		require.NoError(t, jwe.Settings(jwe.WithDisabledKeyAlgorithms()), `Settings(WithDisabledKeyAlgorithms()) with no args should clear the set`)
		got, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.RSA1_5(), rsaPrivKey))
		require.NoError(t, err, `Decrypt should succeed after the disabled set is cleared`)
		require.Equal(t, plaintext, got, `Decrypt should return the original plaintext after re-enabling`)
	})
}

// Embedding a named interface avoids hiding the Set method on jwk.Set.
type shrinkableSet interface{ jwk.Set }
type shrinkingSet struct {
	shrinkableSet

	after int
}

func (s shrinkingSet) Key(i int) (jwk.Key, bool) {
	if i == s.after {
		_ = s.shrinkableSet.Clear()
	}
	return s.shrinkableSet.Key(i)
}

func TestShrinkingKeySet(t *testing.T) {
	raw := bytes.Repeat([]byte{42}, 16)
	key, err := jwk.Import[jwk.Key](raw)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.KeyIDKey, "test"))
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.DIRECT()))
	other, err := key.Clone()
	require.NoError(t, err)
	require.NoError(t, other.Set("other", true))

	payload := []byte("payload")
	wire, err := jwe.Encrypt(payload, jwe.WithKey(jwa.DIRECT(), raw), jwe.WithContentEncryption(jwa.A128GCM()))
	require.NoError(t, err)

	testcases := []struct {
		Name  string
		After int
		Error bool
	}{
		{Name: "cleared before first candidate", After: 0, Error: true},
		{Name: "cleared after first candidate", After: 1},
	}
	for _, tc := range testcases {
		t.Run(tc.Name, func(t *testing.T) {
			set := jwk.NewSet()
			require.NoError(t, set.AddKey(key))
			require.NoError(t, set.AddKey(other))

			var got []byte
			var err error
			require.NotPanics(t, func() {
				got, err = jwe.Decrypt(wire, jwe.WithKeySet(shrinkingSet{set, tc.After}, jwe.WithRequireKid(false)))
			})
			if tc.Error {
				require.ErrorIs(t, err, jwe.DecryptError())
				require.Contains(t, err.Error(), "tried 0 keys")
				require.NotContains(t, err.Error(), "%!")
				return
			}
			require.NoError(t, err)
			require.Equal(t, payload, got)
		})
	}
}

// TestDecryptKeySetPBES2RequiresKeyAlgorithm pins that jwe.WithKeySet uses a
// PBES2 algorithm only when the JWK declares it in "alg". The set holds the
// correct password, so a successful decrypt would mean the algorithm was taken
// from the message header.
func TestDecryptKeySetPBES2RequiresKeyAlgorithm(t *testing.T) {
	const payload = `lorem ipsum dolor sit amet`
	const kid = `password`
	password := []byte(`abracadabra`)

	newKey := func(t *testing.T, alg ...jwa.KeyEncryptionAlgorithm) jwk.Key {
		key, err := jwk.Import[jwk.Key](password)
		require.NoError(t, err)
		require.NoError(t, key.Set(jwk.KeyIDKey, kid))
		for _, a := range alg {
			require.NoError(t, key.Set(jwk.AlgorithmKey, a))
		}
		return key
	}
	newSet := func(t *testing.T, keys ...jwk.Key) jwk.Set {
		set := jwk.NewSet()
		for _, key := range keys {
			require.NoError(t, set.AddKey(key))
		}
		return set
	}

	for _, alg := range []jwa.KeyEncryptionAlgorithm{jwa.PBES2_HS256_A128KW(), jwa.PBES2_HS384_A192KW(), jwa.PBES2_HS512_A256KW()} {
		t.Run(alg.String(), func(t *testing.T) {
			hdrs := jwe.NewHeaders()
			require.NoError(t, hdrs.Set(jwe.KeyIDKey, kid))

			compact, err := jwe.Encrypt([]byte(payload),
				jwe.WithKey(alg, password, jwe.WithPerRecipientHeaders(hdrs)),
				jwe.WithPBES2Count(1000))
			require.NoError(t, err)

			// With two recipients, "alg" is only in the per-recipient headers.
			multi, err := jwe.Encrypt([]byte(payload), jwe.WithJSON(),
				jwe.WithKey(alg, password, jwe.WithPerRecipientHeaders(hdrs)),
				jwe.WithKey(alg, password, jwe.WithPerRecipientHeaders(hdrs)),
				jwe.WithPBES2Count(1000))
			require.NoError(t, err)

			for name, msg := range map[string][]byte{"protected header": compact, "recipient header": multi} {
				t.Run(name, func(t *testing.T) {
					for _, requireKid := range []bool{true, false} {
						t.Run(fmt.Sprintf("require kid %t", requireKid), func(t *testing.T) {
							_, err := jwe.Decrypt(msg, jwe.WithKeySet(newSet(t, newKey(t)), jwe.WithRequireKid(requireKid), jwe.WithInferAlgorithmFromKey(true)))
							require.ErrorIs(t, err, jwe.DecryptError())
							require.ErrorContains(t, err, `key "password" in set has no "alg" field`)
							require.ErrorContains(t, err, `set "alg" on the JWK`)
							require.ErrorContains(t, err, `jwe.WithKey`)

							plaintext, err := jwe.Decrypt(msg, jwe.WithKeySet(newSet(t, newKey(t, alg)), jwe.WithRequireKid(requireKid)))
							require.NoError(t, err, `a JWK that declares the PBES2 algorithm should decrypt`)
							require.Equal(t, payload, string(plaintext))
						})
					}

					plaintext, err := jwe.Decrypt(msg, jwe.WithKey(alg, newKey(t)))
					require.NoError(t, err, `jwe.WithKey with an explicit algorithm should decrypt`)
					require.Equal(t, payload, string(plaintext))
				})
			}
		})
	}
}

// TestDecryptKeySetKeyWithoutAlgorithm pins that jwe.WithKeySet skips a key
// without "alg" unless jwe.WithInferAlgorithmFromKey(true) is given.
func TestDecryptKeySetKeyWithoutAlgorithm(t *testing.T) {
	const payload = `lorem ipsum dolor sit amet`
	const kid = `key-1`

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	octets := bytes.Repeat([]byte{42}, 32)

	for _, tc := range []struct {
		alg        jwa.KeyEncryptionAlgorithm
		encryptKey any
		decryptKey any
		declared   bool // the key must declare "alg" even with the option
	}{
		{alg: jwa.RSA_OAEP_256(), encryptKey: &rsaKey.PublicKey, decryptKey: rsaKey},
		{alg: jwa.ECDH_ES_A256KW(), encryptKey: &ecKey.PublicKey, decryptKey: ecKey},
		{alg: jwa.A256KW(), encryptKey: octets, decryptKey: octets},
		{alg: jwa.DIRECT(), encryptKey: octets, decryptKey: octets, declared: true},
		{alg: jwa.PBES2_HS256_A128KW(), encryptKey: octets, decryptKey: octets, declared: true},
	} {
		t.Run(tc.alg.String(), func(t *testing.T) {
			hdrs := jwe.NewHeaders()
			require.NoError(t, hdrs.Set(jwe.KeyIDKey, kid))
			encrypted, err := jwe.Encrypt([]byte(payload),
				jwe.WithKey(tc.alg, tc.encryptKey, jwe.WithPerRecipientHeaders(hdrs)),
				jwe.WithPBES2Count(1000))
			require.NoError(t, err)

			key, err := jwk.Import[jwk.Key](tc.decryptKey)
			require.NoError(t, err)
			require.NoError(t, key.Set(jwk.KeyIDKey, kid))
			withoutAlg := jwk.NewSet()
			require.NoError(t, withoutAlg.AddKey(key))

			declaredKey, err := key.Clone()
			require.NoError(t, err)
			require.NoError(t, declaredKey.Set(jwk.AlgorithmKey, tc.alg))
			withAlg := jwk.NewSet()
			require.NoError(t, withAlg.AddKey(declaredKey))

			for _, requireKid := range []bool{true, false} {
				t.Run(fmt.Sprintf("require kid %t", requireKid), func(t *testing.T) {
					for name, options := range map[string][]jwe.WithKeySetSuboption{
						"default":      {jwe.WithRequireKid(requireKid)},
						"option false": {jwe.WithRequireKid(requireKid), jwe.WithInferAlgorithmFromKey(false)},
					} {
						t.Run(name, func(t *testing.T) {
							_, err := jwe.Decrypt(encrypted, jwe.WithKeySet(withoutAlg, options...))
							require.ErrorIs(t, err, jwe.DecryptError())
							require.ErrorContains(t, err, `key "key-1" in set has no "alg" field`)
							require.ErrorContains(t, err, `jwe.WithInferAlgorithmFromKey(true)`)

							plaintext, err := jwe.Decrypt(encrypted, jwe.WithKeySet(withAlg, options...))
							require.NoError(t, err, `a key that declares "alg" should decrypt`)
							require.Equal(t, payload, string(plaintext))
						})
					}

					t.Run("option true", func(t *testing.T) {
						options := []jwe.WithKeySetSuboption{jwe.WithRequireKid(requireKid), jwe.WithInferAlgorithmFromKey(true)}

						plaintext, err := jwe.Decrypt(encrypted, jwe.WithKeySet(withAlg, options...))
						require.NoError(t, err, `a key that declares "alg" should decrypt`)
						require.Equal(t, payload, string(plaintext))

						plaintext, err = jwe.Decrypt(encrypted, jwe.WithKeySet(withoutAlg, options...))
						if tc.declared {
							require.ErrorIs(t, err, jwe.DecryptError())
							require.ErrorContains(t, err, `key "key-1" in set has no "alg" field`)
							require.ErrorContains(t, err, `from the message header`)
							return
						}
						require.NoError(t, err)
						require.Equal(t, payload, string(plaintext))
					})
				})
			}
		})
	}
}

// TestDecryptKeySetInferredAlgorithmFitsKeyType pins that
// jwe.WithInferAlgorithmFromKey(true) uses the message's "alg" only if it fits
// the type of the key.
func TestDecryptKeySetInferredAlgorithmFitsKeyType(t *testing.T) {
	const payload = `lorem ipsum dolor sit amet`

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	octets := func(n int) []byte { return bytes.Repeat([]byte{42}, n) }

	// One key of each type, to check that the other types are skipped.
	byType := map[jwa.KeyType]any{jwa.RSA(): rsaKey, jwa.EC(): p256, jwa.OKP(): x25519, jwa.OctetSeq(): octets(32)}
	newSet := func(t *testing.T, raw any) jwk.Set {
		key, err := jwk.Import[jwk.Key](raw)
		require.NoError(t, err)
		set := jwk.NewSet()
		require.NoError(t, set.AddKey(key))
		return set
	}

	type testcase struct {
		alg        jwa.KeyEncryptionAlgorithm
		encryptKey any
		decryptKey any
		fits       []jwa.KeyType
	}
	testcases := make([]testcase, 0, 25)
	for _, alg := range []jwa.KeyEncryptionAlgorithm{jwa.RSA1_5(), jwa.RSA_OAEP(), jwa.RSA_OAEP_256(), jwa.RSA_OAEP_384(), jwa.RSA_OAEP_512()} {
		testcases = append(testcases, testcase{alg, &rsaKey.PublicKey, rsaKey, []jwa.KeyType{jwa.RSA()}})
	}
	for _, alg := range []jwa.KeyEncryptionAlgorithm{jwa.ECDH_ES(), jwa.ECDH_ES_A128KW(), jwa.ECDH_ES_A192KW(), jwa.ECDH_ES_A256KW()} {
		fits := []jwa.KeyType{jwa.EC(), jwa.OKP()}
		testcases = append(testcases, testcase{alg, &p256.PublicKey, p256, fits}, testcase{alg, x25519.PublicKey(), x25519, fits})
	}
	testcases = append(testcases,
		testcase{jwa.HPKE_0_KE(), &p256.PublicKey, p256, []jwa.KeyType{jwa.EC()}},
		testcase{jwa.HPKE_1_KE(), &p384.PublicKey, p384, []jwa.KeyType{jwa.EC()}},
		testcase{jwa.HPKE_2_KE(), &p521.PublicKey, p521, []jwa.KeyType{jwa.EC()}},
		testcase{jwa.HPKE_3_KE(), x25519.PublicKey(), x25519, []jwa.KeyType{jwa.OKP()}},
		testcase{jwa.HPKE_4_KE(), x25519.PublicKey(), x25519, []jwa.KeyType{jwa.OKP()}},
		testcase{jwa.HPKE_7_KE(), &p256.PublicKey, p256, []jwa.KeyType{jwa.EC()}},
		testcase{jwa.A128KW(), octets(16), octets(16), []jwa.KeyType{jwa.OctetSeq()}},
		testcase{jwa.A192KW(), octets(24), octets(24), []jwa.KeyType{jwa.OctetSeq()}},
		testcase{jwa.A256KW(), octets(32), octets(32), []jwa.KeyType{jwa.OctetSeq()}},
		testcase{jwa.A128GCMKW(), octets(16), octets(16), []jwa.KeyType{jwa.OctetSeq()}},
		testcase{jwa.A192GCMKW(), octets(24), octets(24), []jwa.KeyType{jwa.OctetSeq()}},
		testcase{jwa.A256GCMKW(), octets(32), octets(32), []jwa.KeyType{jwa.OctetSeq()}},
	)

	covered := make(map[string]struct{})
	for _, tc := range testcases {
		covered[tc.alg.String()] = struct{}{}
		t.Run(fmt.Sprintf("%s with %T", tc.alg, tc.decryptKey), func(t *testing.T) {
			encrypted, err := jwe.Encrypt([]byte(payload), jwe.WithKey(tc.alg, tc.encryptKey))
			require.NoError(t, err)

			plaintext, err := jwe.Decrypt(encrypted, jwe.WithKeySet(newSet(t, tc.decryptKey), jwe.WithRequireKid(false), jwe.WithInferAlgorithmFromKey(true)))
			require.NoError(t, err)
			require.Equal(t, payload, string(plaintext))

			for kty, raw := range byType {
				_, err := jwe.Decrypt(encrypted, jwe.WithKeySet(newSet(t, raw), jwe.WithRequireKid(false), jwe.WithInferAlgorithmFromKey(true)))
				if slices.Contains(tc.fits, kty) {
					if err != nil {
						require.NotContains(t, err.Error(), `does not fit its key type`)
					}
					continue
				}
				require.ErrorIs(t, err, jwe.DecryptError())
				require.ErrorContains(t, err, fmt.Sprintf(`the algorithm %q from the message header does not fit its key type %q`, tc.alg, kty))
			}
		})
	}

	// Every built-in algorithm is either tested above or never inferred.
	for _, alg := range []jwa.KeyEncryptionAlgorithm{jwa.DIRECT(), jwa.PBES2_HS256_A128KW(), jwa.PBES2_HS384_A192KW(), jwa.PBES2_HS512_A256KW()} {
		covered[alg.String()] = struct{}{}
	}
	for _, alg := range jwa.KeyEncryptionAlgorithms() {
		if strings.HasPrefix(alg.String(), "TEST-") {
			continue // registered by another test
		}
		require.Contains(t, covered, alg.String())
	}
}
