# Extension Modules

In v4, optional features are provided as standalone modules under [`github.com/jwx-go`](https://github.com/jwx-go). Each module registers itself automatically via `init()` — just import the module for its side effects.

> **Note**: Extension modules register their algorithms from `init()` and **panic** if registration fails. This is intentional: a failed registration means the extension is unusable, and panicking at import time surfaces the problem immediately rather than at a later, confusing call site. See each module's package godoc for details.

### Signature Algorithms

| Module | Algorithm | Key Package |
|:-------|:----------|:------------|
| [`github.com/jwx-go/mldsa/v4`](https://github.com/jwx-go/mldsa) | ML-DSA-44, ML-DSA-65, ML-DSA-87 — **only needed on Go 1.26**; jwx has native ML-DSA from Go 1.27 on | [`filippo.io/mldsa`](https://pkg.go.dev/filippo.io/mldsa) |
| [`github.com/jwx-go/ed448/v4`](https://github.com/jwx-go/ed448) | EdDSA (Ed448) | [`github.com/cloudflare/circl/sign/ed448`](https://pkg.go.dev/github.com/cloudflare/circl/sign/ed448) |
| [`github.com/jwx-go/es256k/v4`](https://github.com/jwx-go/es256k) | ES256K (secp256k1) | [`github.com/decred/dcrd/dcrec/secp256k1/v4`](https://pkg.go.dev/github.com/decred/dcrd/dcrec/secp256k1/v4) |
| [`github.com/jwx-go/compsig/v4`](https://github.com/jwx-go/compsig) | ML-DSA composite signatures (ML-DSA-44/65/87 paired with ES256/ES384/Ed25519/Ed448) per draft-ietf-jose-pq-composite-sigs — **experimental, draft-spec** | [`filippo.io/mldsa`](https://pkg.go.dev/filippo.io/mldsa) + stdlib/circl |

### Key Agreement / Encryption

| Module | Capability | Key Package |
|:-------|:-----------|:------------|
| [`github.com/jwx-go/x448/v4`](https://github.com/jwx-go/x448) | X448 ECDH-ES, HPKE with DHKEM(X448) | [`github.com/cloudflare/circl/dh/x448`](https://pkg.go.dev/github.com/cloudflare/circl/dh/x448) |
| [`github.com/jwx-go/mlkem/v4`](https://github.com/jwx-go/mlkem) | ML-KEM-768/1024 per draft-ietf-jose-pqc-kem-05 — experimental alternative | [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem) |
| [`github.com/jwx-go/hpkepq/v4`](https://github.com/jwx-go/hpkepq) | Post-quantum and hybrid HPKE key encryption — experimental, preferred | [`crypto/hpke`](https://pkg.go.dev/crypto/hpke) |

### Tooling / Backends

| Module | Capability |
|:-------|:-----------|
| [`github.com/jwx-go/jwkfetch/v4`](https://github.com/jwx-go/jwkfetch) | HTTP JWK Set retrieval — one-shot `Client` and background-refreshed `Cache` (backed by [`httprc`](https://github.com/lestrrat-go/httprc)). Holds the HTTP fetch surface so core `jwk` does not implement HTTP retrieval or depend on `httprc`. |
| [`github.com/jwx-go/jwxfilter/v4`](https://github.com/jwx-go/jwxfilter) | Filter and introspection helpers for `jwt.Token`, `jws.Headers`, `jwe.Headers`, `jwk.Key`, and `openid.Token`. Extracted from core in v4 — the JOSE operations (sign/verify/encrypt/decrypt/parse) do not depend on it. |
| [`github.com/jwx-go/asmbase64/v4`](https://github.com/jwx-go/asmbase64) | Assembly-optimized base64 backend via [`segmentio/asm`](https://github.com/segmentio/asm) |

* [ML-DSA (Post-Quantum Signatures)](#ml-dsa-post-quantum-signatures)
  * [Signing and Verifying](#signing-and-verifying)
  * [Working with JWK](#working-with-jwk)
  * [Exporting Keys](#exporting-keys)
* [Ed448](#ed448)
* [ES256K (secp256k1)](#es256k-secp256k1)
* [Composite Signatures (compsig)](#composite-signatures-compsig)
* [X448](#x448)
  * [HPKE-5-KE (AES-256-GCM)](#hpke-5-ke-aes-256-gcm)
  * [HPKE-6-KE (ChaCha20Poly1305)](#hpke-6-ke-chacha20poly1305)
* [Post-Quantum HPKE (hpkepq)](#post-quantum-hpke-hpkepq)
* [ML-KEM](#ml-kem)
* [HTTP JWK Set Retrieval (jwkfetch)](#http-jwk-set-retrieval-jwkfetch)
* [Filters and Introspection (jwxfilter)](#filters-and-introspection-jwxfilter)
* [Assembly base64 (asmbase64)](#assembly-base64-asmbase64)

---

# ML-DSA (Post-Quantum Signatures)

ML-DSA is a post-quantum digital signature scheme standardized in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). It comes in three parameter sets with increasing security levels:

| Parameter Set | NIST Level | Use Case |
|:--------------|:-----------|:---------|
| ML-DSA-44 | 2 | Smallest keys and signatures, fastest |
| ML-DSA-65 | 3 | Balanced security and performance |
| ML-DSA-87 | 5 | Highest security |

ML-DSA keys use the `"AKP"` (Algorithm Key Pair) JWK key type. Unlike traditional key types (RSA, EC), AKP keys **require** the `"alg"` field because the key type alone does not determine the algorithm.

## Which implementation you get

From **Go 1.27** on, ML-DSA is built into jwx itself. `crypto/mldsa` is part of the standard library at that version, so `jwa.MLDSA44()`, `jwa.MLDSA65()`, and `jwa.MLDSA87()` are registered automatically and raw `*mldsa.PrivateKey` / `*mldsa.PublicKey` values from `crypto/mldsa` work with `jws.Sign`, `jws.Verify`, `jwk.Import`, and `jwk.Export`. No import and no extension module are required.

A FIPS 140-3 build has two version requirements. Go 1.27 or later is required for jwx's native ML-DSA path. A build
that pins a frozen Go Cryptographic Module with `GOFIPS140` also needs a module version that implements ML-DSA.
Turning FIPS mode on does not add ML-DSA to a module that lacks it. For example, with jwx v4.7.2 and Go 1.27.5 on
linux/amd64, a build with `GOFIPS140=v1.26.0` signed and verified an ML-DSA-44 compact JWS. On the same toolchain,
`GOFIPS140=v1.0.0` failed at `crypto/mldsa.NewPrivateKey`, before jwx signing. Both builds reported FIPS mode enabled.
Go 1.27.5 is the first Go 1.27 patch that ships the validated revision of
[Go Cryptographic Module v1.26.0](https://go.dev/doc/security/fips140#go-cryptographic-module-v1260). Earlier Go 1.27
patches ship an earlier revision under the same module version label. The validation is
[CMVP certificate #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581),
which covers the Go module in its validated scope, not jwx or applications built with it.

On **Go 1.26**, jwx registers no ML-DSA algorithms, and ML-DSA needs [`github.com/jwx-go/mldsa/v4`](https://github.com/jwx-go/mldsa) imported for its side effects, with raw keys from [`filippo.io/mldsa`](https://pkg.go.dev/filippo.io/mldsa).

Importing the extension module on Go 1.27 is harmless. From `jwx-go/mldsa` v4.0.5 on it detects jwx's registration and bridges `filippo.io/mldsa` keys onto it instead of registering the algorithms a second time, so code mid-migration keeps working. Earlier versions of the extension panic at startup on that combination, because the duplicate registration is rejected. The extension is scheduled for deprecation once Go 1.26 support is dropped.

Each example below is shown twice, once per toolchain. The Go 1.27 version is the one to write in new code.

## Signing and Verifying

### Go 1.27 and later

```go
package examples_test

import (
	"crypto/mldsa"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
)

func Example_mldsa_sign_verify() {
	// ML-DSA is a post-quantum digital signature scheme (FIPS 204). On Go
	// 1.27 it comes from the standard library's crypto/mldsa, which jwx
	// supports natively: no extension module, no side-effect import, and
	// nothing to register.

	// Generate an ML-DSA-65 key pair. ML-DSA comes in three parameter sets:
	//   - ML-DSA-44 (NIST Level 2, smallest/fastest)
	//   - ML-DSA-65 (NIST Level 3, balanced)
	//   - ML-DSA-87 (NIST Level 5, highest security)
	// Each parameter set determines the key and signature sizes.
	// GenerateKey takes a crypto/mldsa.Parameters to select the variant.
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		fmt.Printf("failed to generate ML-DSA key: %s\n", err)
		return
	}

	payload := []byte("Hello, post-quantum world!")

	// jws.Sign accepts a raw *crypto/mldsa.PrivateKey directly. The
	// algorithm must match the key's parameter set; a mismatched algorithm,
	// such as MLDSA44() with an ML-DSA-65 key, is rejected.
	signed, err := jws.Sign(payload, jws.WithKey(jwa.MLDSA65(), sk))
	if err != nil {
		fmt.Printf("failed to sign payload: %s\n", err)
		return
	}

	// Verification uses the public key extracted from the private key via
	// PublicKey(). Like signing, a raw *crypto/mldsa.PublicKey is accepted
	// directly.
	// You could also pass the private key itself — the verifier extracts
	// the public key internally.
	verified, err := jws.Verify(signed, jws.WithKey(jwa.MLDSA65(), sk.PublicKey()))
	if err != nil {
		fmt.Printf("failed to verify signature: %s\n", err)
		return
	}

	fmt.Printf("%s\n", verified)
	// OUTPUT:
	// Hello, post-quantum world!
}
```
source: [examples/mldsa_sign_verify_go127_example_test.go](https://github.com/jwx-go/examples/blob/v4/mldsa_sign_verify_go127_example_test.go)

### Go 1.26

```go
package examples_test

import (
	"fmt"

	"filippo.io/mldsa"
	jwxmldsa "github.com/jwx-go/mldsa/v4"
	"github.com/lestrrat-go/jwx/v4/jws"
)

func Example_mldsa_sign_verify() {
	// ML-DSA is a post-quantum digital signature scheme (FIPS 204). On Go
	// 1.26 it comes from github.com/jwx-go/mldsa/v4, imported for its side
	// effects: init() registers the algorithms, the key importers and
	// exporters, and the JWS signers and verifiers.

	// Generate an ML-DSA-65 key pair. ML-DSA comes in three parameter sets:
	//   - ML-DSA-44 (NIST Level 2, smallest/fastest)
	//   - ML-DSA-65 (NIST Level 3, balanced)
	//   - ML-DSA-87 (NIST Level 5, highest security)
	// Each parameter set determines the key and signature sizes.
	// GenerateKey takes a *filippo.io/mldsa.Parameters to select the variant.
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		fmt.Printf("failed to generate ML-DSA key: %s\n", err)
		return
	}

	payload := []byte("Hello, post-quantum world!")

	// jws.Sign accepts a raw *filippo.io/mldsa.PrivateKey directly. The
	// algorithm must match the key's parameter set; a mismatched algorithm,
	// such as MLDSA44() with an ML-DSA-65 key, is rejected.
	signed, err := jws.Sign(payload, jws.WithKey(jwxmldsa.MLDSA65(), sk))
	if err != nil {
		fmt.Printf("failed to sign payload: %s\n", err)
		return
	}

	// Verification uses the public key extracted from the private key via
	// PublicKey(). Like signing, a raw *filippo.io/mldsa.PublicKey is accepted
	// directly.
	// You could also pass the private key itself — the verifier extracts
	// the public key internally.
	verified, err := jws.Verify(signed, jws.WithKey(jwxmldsa.MLDSA65(), sk.PublicKey()))
	if err != nil {
		fmt.Printf("failed to verify signature: %s\n", err)
		return
	}

	fmt.Printf("%s\n", verified)
	// OUTPUT:
	// Hello, post-quantum world!
}
```
source: [examples/mldsa_sign_verify_pre_go127_example_test.go](https://github.com/jwx-go/examples/blob/v4/mldsa_sign_verify_pre_go127_example_test.go)

## Working with JWK

### Go 1.27 and later

```go
package examples_test

import (
	"crypto/mldsa"
	"encoding/json"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

func Example_mldsa_jwk() {
	// ML-DSA keys can be represented as JWK using the "AKP" (Algorithm Key Pair)
	// key type. Unlike traditional key types (RSA, EC) where the algorithm is
	// optional, AKP keys REQUIRE the "alg" field because the key type alone
	// does not determine the algorithm — the parameter set (ML-DSA-44/65/87)
	// must be specified explicitly.

	// Generate a raw ML-DSA-44 key pair.
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		fmt.Printf("failed to generate ML-DSA key: %s\n", err)
		return
	}

	// jwk.Import converts the raw *crypto/mldsa.PrivateKey into a jwk.Key.
	// The resulting JWK will have kty="AKP", alg="ML-DSA-44", and both
	// "pub" and "priv" fields populated.
	privJWK, err := jwk.Import[jwk.Key](sk)
	if err != nil {
		fmt.Printf("failed to import key to JWK: %s\n", err)
		return
	}

	fmt.Printf("kty: %s\n", privJWK.KeyType())

	alg, ok := privJWK.Algorithm()
	if !ok {
		fmt.Println("missing algorithm")
		return
	}
	fmt.Printf("alg: %s\n", alg)

	// JWK keys can be serialized to JSON for storage or transmission.
	// The JSON representation follows the AKP key format with base64url-encoded
	// "pub" (public key bytes) and "priv" (seed bytes) fields.
	serialized, err := json.Marshal(privJWK)
	if err != nil {
		fmt.Printf("failed to serialize JWK: %s\n", err)
		return
	}

	// Parse back from JSON. jwk.ParseKey resolves "ML-DSA-44" in the "alg"
	// field and reconstructs the key correctly.
	parsed, err := jwk.ParseKey(serialized)
	if err != nil {
		fmt.Printf("failed to parse JWK: %s\n", err)
		return
	}

	// The parsed JWK key is fully functional — it can be used for signing
	// just like the original. This demonstrates that JWK serialization
	// round-trips correctly for ML-DSA keys.
	payload := []byte("round-trip test")
	signed, err := jws.Sign(payload, jws.WithKey(jwa.MLDSA44(), parsed))
	if err != nil {
		fmt.Printf("failed to sign with parsed JWK: %s\n", err)
		return
	}

	// Derive the public JWK from the private JWK for verification.
	// PublicKey() strips the "priv" field, leaving only "pub".
	pubJWK, err := parsed.PublicKey()
	if err != nil {
		fmt.Printf("failed to derive public key: %s\n", err)
		return
	}

	verified, err := jws.Verify(signed, jws.WithKey(jwa.MLDSA44(), pubJWK))
	if err != nil {
		fmt.Printf("failed to verify with public JWK: %s\n", err)
		return
	}

	fmt.Printf("%s\n", verified)
	// OUTPUT:
	// kty: AKP
	// alg: ML-DSA-44
	// round-trip test
}
```
source: [examples/mldsa_jwk_go127_example_test.go](https://github.com/jwx-go/examples/blob/v4/mldsa_jwk_go127_example_test.go)

### Go 1.26

```go
package examples_test

import (
	"encoding/json"
	"fmt"

	"filippo.io/mldsa"
	jwxmldsa "github.com/jwx-go/mldsa/v4"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

func Example_mldsa_jwk() {
	// ML-DSA keys can be represented as JWK using the "AKP" (Algorithm Key Pair)
	// key type. Unlike traditional key types (RSA, EC) where the algorithm is
	// optional, AKP keys REQUIRE the "alg" field because the key type alone
	// does not determine the algorithm — the parameter set (ML-DSA-44/65/87)
	// must be specified explicitly.

	// Generate a raw ML-DSA-44 key pair.
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		fmt.Printf("failed to generate ML-DSA key: %s\n", err)
		return
	}

	// jwk.Import converts the raw *filippo.io/mldsa.PrivateKey into a jwk.Key.
	// The resulting JWK will have kty="AKP", alg="ML-DSA-44", and both
	// "pub" and "priv" fields populated.
	privJWK, err := jwk.Import[jwk.Key](sk)
	if err != nil {
		fmt.Printf("failed to import key to JWK: %s\n", err)
		return
	}

	fmt.Printf("kty: %s\n", privJWK.KeyType())

	alg, ok := privJWK.Algorithm()
	if !ok {
		fmt.Println("missing algorithm")
		return
	}
	fmt.Printf("alg: %s\n", alg)

	// JWK keys can be serialized to JSON for storage or transmission.
	// The JSON representation follows the AKP key format with base64url-encoded
	// "pub" (public key bytes) and "priv" (seed bytes) fields.
	serialized, err := json.Marshal(privJWK)
	if err != nil {
		fmt.Printf("failed to serialize JWK: %s\n", err)
		return
	}

	// Parse back from JSON. jwk.ParseKey resolves "ML-DSA-44" in the "alg"
	// field and reconstructs the key correctly.
	parsed, err := jwk.ParseKey(serialized)
	if err != nil {
		fmt.Printf("failed to parse JWK: %s\n", err)
		return
	}

	// The parsed JWK key is fully functional — it can be used for signing
	// just like the original. This demonstrates that JWK serialization
	// round-trips correctly for ML-DSA keys.
	payload := []byte("round-trip test")
	signed, err := jws.Sign(payload, jws.WithKey(jwxmldsa.MLDSA44(), parsed))
	if err != nil {
		fmt.Printf("failed to sign with parsed JWK: %s\n", err)
		return
	}

	// Derive the public JWK from the private JWK for verification.
	// PublicKey() strips the "priv" field, leaving only "pub".
	pubJWK, err := parsed.PublicKey()
	if err != nil {
		fmt.Printf("failed to derive public key: %s\n", err)
		return
	}

	verified, err := jws.Verify(signed, jws.WithKey(jwxmldsa.MLDSA44(), pubJWK))
	if err != nil {
		fmt.Printf("failed to verify with public JWK: %s\n", err)
		return
	}

	fmt.Printf("%s\n", verified)
	// OUTPUT:
	// kty: AKP
	// alg: ML-DSA-44
	// round-trip test
}
```
source: [examples/mldsa_jwk_pre_go127_example_test.go](https://github.com/jwx-go/examples/blob/v4/mldsa_jwk_pre_go127_example_test.go)

## Exporting Keys

### Go 1.27 and later

```go
package examples_test

import (
	"crypto/mldsa"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

func Example_mldsa_export() {
	// jwk.Export converts a jwk.Key back to a raw key type. For ML-DSA keys,
	// this returns *crypto/mldsa.PrivateKey or *crypto/mldsa.PublicKey,
	// depending on whether the JWK contains the "priv" field.
	//
	// This is useful when you receive an ML-DSA key in JWK format (e.g., from
	// a JWKS endpoint or configuration file) and need the raw key for operations
	// outside of jwx.

	// Generate an ML-DSA-87 key pair — the highest security level (NIST Level 5).
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		fmt.Printf("failed to generate ML-DSA key: %s\n", err)
		return
	}

	// Import the raw key into JWK format.
	privJWK, err := jwk.Import[jwk.Key](sk)
	if err != nil {
		fmt.Printf("failed to import key: %s\n", err)
		return
	}

	// Export back to a raw key. jwk.Export[any] lets the registered exporter
	// choose the concrete type, which for an AKP key with an ML-DSA algorithm
	// is *crypto/mldsa.PrivateKey. The exporter reconstructs the key from
	// the stored seed ("priv" field) and verifies that the derived public key
	// matches the "pub" field.
	exported, err := jwk.Export[any](privJWK)
	if err != nil {
		fmt.Printf("failed to export key: %s\n", err)
		return
	}

	exportedSK, ok := exported.(*mldsa.PrivateKey)
	if !ok {
		fmt.Printf("unexpected key type: %T\n", exported)
		return
	}

	// The exported key is identical to the original — the import/export
	// cycle is lossless.
	fmt.Printf("key type: %s\n", jwa.AKP())
	fmt.Printf("keys match: %t\n", sk.Equal(exportedSK))
	// OUTPUT:
	// key type: AKP
	// keys match: true
}
```
source: [examples/mldsa_export_go127_example_test.go](https://github.com/jwx-go/examples/blob/v4/mldsa_export_go127_example_test.go)

### Go 1.26

```go
package examples_test

import (
	"fmt"

	"filippo.io/mldsa"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

func Example_mldsa_export() {
	// jwk.Export converts a jwk.Key back to a raw key type. For ML-DSA keys,
	// this returns *filippo.io/mldsa.PrivateKey or
	// *filippo.io/mldsa.PublicKey, depending on whether the JWK contains the
	// "priv" field.
	//
	// This is useful when you receive an ML-DSA key in JWK format (e.g., from
	// a JWKS endpoint or configuration file) and need the raw key for operations
	// outside of jwx.

	// Generate an ML-DSA-87 key pair — the highest security level (NIST Level 5).
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		fmt.Printf("failed to generate ML-DSA key: %s\n", err)
		return
	}

	// Import the raw key into JWK format.
	privJWK, err := jwk.Import[jwk.Key](sk)
	if err != nil {
		fmt.Printf("failed to import key: %s\n", err)
		return
	}

	// Export back to a raw key. jwk.Export[any] lets the registered exporter
	// choose the concrete type, which for an AKP key with an ML-DSA algorithm
	// is *filippo.io/mldsa.PrivateKey. The exporter reconstructs the key from
	// the stored seed ("priv" field) and verifies that the derived public key
	// matches the "pub" field.
	exported, err := jwk.Export[any](privJWK)
	if err != nil {
		fmt.Printf("failed to export key: %s\n", err)
		return
	}

	exportedSK, ok := exported.(*mldsa.PrivateKey)
	if !ok {
		fmt.Printf("unexpected key type: %T\n", exported)
		return
	}

	// The exported key is identical to the original — the import/export
	// cycle is lossless.
	fmt.Printf("key type: %s\n", jwa.AKP())
	fmt.Printf("keys match: %t\n", sk.Equal(exportedSK))
	// OUTPUT:
	// key type: AKP
	// keys match: true
}
```
source: [examples/mldsa_export_pre_go127_example_test.go](https://github.com/jwx-go/examples/blob/v4/mldsa_export_pre_go127_example_test.go)

---

# Ed448

Ed448 is an Edwards curve providing ~224-bit security (NIST Level 3). It uses the EdDSA signature scheme but with a different curve than Ed25519.

To use Ed448, import [`github.com/jwx-go/ed448/v4`](https://github.com/jwx-go/ed448) for its side effects. Raw keys come from [`github.com/cloudflare/circl/sign/ed448`](https://pkg.go.dev/github.com/cloudflare/circl/sign/ed448).

```go
package examples_test

import (
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/sign/ed448"
	ed448ext "github.com/jwx-go/ed448/v4"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

func Example_jws_ed448() {
	// Generate an Ed448 key pair
	pub, priv, err := ed448.GenerateKey(nil)
	if err != nil {
		fmt.Printf("failed to generate key: %s\n", err)
		return
	}

	payload := []byte("Hello, Ed448!")

	// Sign and verify with raw keys
	signed, err := jws.Sign(payload, jws.WithKey(ed448ext.EdDSAEd448(), priv))
	if err != nil {
		fmt.Printf("failed to sign: %s\n", err)
		return
	}

	verified, err := jws.Verify(signed, jws.WithKey(ed448ext.EdDSAEd448(), pub))
	if err != nil {
		fmt.Printf("failed to verify: %s\n", err)
		return
	}
	fmt.Printf("%s\n", verified)

	// Import raw keys into JWK
	jwkPriv, err := jwk.Import[jwk.Key](priv)
	if err != nil {
		fmt.Printf("failed to import private key: %s\n", err)
		return
	}

	jwkPub, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		fmt.Printf("failed to import public key: %s\n", err)
		return
	}

	// Sign and verify with JWK keys
	signed, err = jws.Sign(payload, jws.WithKey(ed448ext.EdDSAEd448(), jwkPriv))
	if err != nil {
		fmt.Printf("failed to sign with JWK key: %s\n", err)
		return
	}

	verified, err = jws.Verify(signed, jws.WithKey(ed448ext.EdDSAEd448(), jwkPub))
	if err != nil {
		fmt.Printf("failed to verify with JWK key: %s\n", err)
		return
	}
	fmt.Printf("%s\n", verified)

	// JWK JSON round-trip
	buf, err := json.MarshalIndent(jwkPriv, "", "  ")
	if err != nil {
		fmt.Printf("failed to marshal JWK: %s\n", err)
		return
	}

	parsed, err := jwk.ParseKey(buf)
	if err != nil {
		fmt.Printf("failed to parse JWK: %s\n", err)
		return
	}
	_ = parsed

	// Output:
	// Hello, Ed448!
	// Hello, Ed448!
}
```
source: [examples/jws_ed448_example_test.go](https://github.com/jwx-go/examples/blob/v4/jws_ed448_example_test.go)

---

# ES256K (secp256k1)

ES256K is the ECDSA signature algorithm using the secp256k1 curve and SHA-256. It is widely used in blockchain ecosystems (Bitcoin, Ethereum) but is not part of the core JWA standard.

To use ES256K, import [`github.com/jwx-go/es256k/v4`](https://github.com/jwx-go/es256k) for its side effects. Because ES256K uses standard ECDSA, keys are regular `*ecdsa.PrivateKey` / `*ecdsa.PublicKey` with the secp256k1 curve from [`github.com/decred/dcrd/dcrec/secp256k1/v4`](https://pkg.go.dev/github.com/decred/dcrd/dcrec/secp256k1/v4). JWK representation uses `kty="EC"` with `crv="secp256k1"`.

```go
package examples_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	jwxes256k "github.com/jwx-go/es256k/v4"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

func Example_jws_sign_es256k() {
	// ES256K is the ECDSA signature algorithm using the secp256k1 curve
	// and SHA-256. It is widely used in blockchain ecosystems (Bitcoin,
	// Ethereum) but is not part of the core JWA standard — jwx provides
	// it as an opt-in extension via github.com/jwx-go/es256k/v4.
	//
	// Importing the package for side effects registers:
	//   - The "secp256k1" elliptic curve in jwa
	//   - The "ES256K" signature algorithm in jwa/jws
	//   - The curve-to-ECDSA mapping so jwk can handle secp256k1 keys
	//
	// After registration, secp256k1 keys work like any other ECDSA key
	// (P-256, P-384, etc.) throughout jwx.

	// Generate an ECDSA key on the secp256k1 curve. Because ES256K uses
	// standard ECDSA, key generation uses crypto/ecdsa with the secp256k1
	// curve from the dcrd library — there is no custom key type.
	privkey, err := ecdsa.GenerateKey(secp256k1.S256(), rand.Reader) //nolint:staticcheck
	if err != nil {
		fmt.Printf("failed to generate key: %s\n", err)
		return
	}

	payload := []byte("Hello, secp256k1!")

	// Sign the payload with ES256K. jws.WithKey takes the algorithm
	// identifier and the raw *ecdsa.PrivateKey — no JWK wrapping needed.
	// The registered signer maps ES256K to the secp256k1+SHA-256 dsig
	// algorithm internally.
	signed, err := jws.Sign(payload, jws.WithKey(jwxes256k.ES256K(), privkey))
	if err != nil {
		fmt.Printf("failed to sign: %s\n", err)
		return
	}

	// Verification can use either a raw *ecdsa.PublicKey or a jwk.Key.
	// Here we demonstrate both approaches.

	// Approach 1: verify with the raw public key directly.
	verified, err := jws.Verify(signed, jws.WithKey(jwxes256k.ES256K(), &privkey.PublicKey))
	if err != nil {
		fmt.Printf("failed to verify with raw key: %s\n", err)
		return
	}
	fmt.Printf("%s\n", verified)

	// Approach 2: import the public key into a JWK first, then verify.
	// This is useful when distributing keys in JWK format — the resulting
	// JWK will have kty="EC" and crv="secp256k1", the same structure as
	// any other EC key.
	pubJWK, err := jwk.Import[jwk.Key](&privkey.PublicKey)
	if err != nil {
		fmt.Printf("failed to import public key: %s\n", err)
		return
	}

	verified, err = jws.Verify(signed, jws.WithKey(jwxes256k.ES256K(), pubJWK))
	if err != nil {
		fmt.Printf("failed to verify with JWK: %s\n", err)
		return
	}
	fmt.Printf("%s\n", verified)
	// OUTPUT:
	// Hello, secp256k1!
	// Hello, secp256k1!
}
```
source: [examples/jws_sign_es256k_example_test.go](https://github.com/jwx-go/examples/blob/v4/jws_sign_es256k_example_test.go)

## Signature malleability (low-S)

ES256K signatures produced and accepted by this module do **not** enforce low-S canonicalization. The underlying `crypto/ecdsa` implementation may emit either of the two mathematically valid `(r, s)` / `(r, n-s)` pairs, and verification accepts both. This matches every other ECDSA algorithm in `jwx` (ES256, ES384, ES512) and is appropriate for JWS, where signatures are bound to a specific payload and are not used as unique identifiers.

If you are bridging JWS-signed material into a system that treats ECDSA signatures as unique identifiers (e.g. Bitcoin-style transaction hashes, or signature-equality caches), you are responsible for applying low-S normalization yourself. Do not assume two verifiable ES256K signatures over the same payload are byte-equal.

---

# X448

X448 is an elliptic curve providing ~224-bit security for key agreement. Unlike X25519, X448 is not in Go's standard library, so jwx v4 provides it as an extension module.

To use X448, import [`github.com/jwx-go/x448/v4`](https://github.com/jwx-go/x448) for its side effects. Raw keys come from [`github.com/cloudflare/circl/dh/x448`](https://pkg.go.dev/github.com/cloudflare/circl/dh/x448). After import, X448 keys work with JWK (`kty=OKP`, `crv=X448`), ECDH-ES key agreement, and HPKE (HPKE-5-KE, HPKE-6-KE).

## HPKE-5-KE (AES-256-GCM)

<!-- INCLUDE(examples/jwe_encrypt_hpke5_example_test.go) -->
```go
package examples_test

import (
  "crypto/rand"
  "fmt"

  circlx448 "github.com/cloudflare/circl/dh/x448"
  "github.com/lestrrat-go/jwx/v4/jwa"
  "github.com/lestrrat-go/jwx/v4/jwe"
  "github.com/lestrrat-go/jwx/v4/jwk"

  // Importing x448 registers X448 key support, ECDH-ES key agreement,
  // and HPKE algorithms (HPKE-5-KE, HPKE-6-KE) with jwx. Without this
  // import, jwx does not know how to handle OKP keys with curve "X448"
  // or the HPKE key encryption algorithms.
  x448mod "github.com/jwx-go/x448/v4"
)

func Example_jwe_encrypt_hpke5() {
  // HPKE (Hybrid Public Key Encryption) is a modern key encapsulation
  // mechanism defined in RFC 9180, adapted for JOSE in
  // draft-ietf-jose-hpke-encrypt. It replaces traditional key wrapping
  // (e.g., RSA-OAEP, ECDH-ES+A256KW) with a KEM/KDF/AEAD triple.
  //
  // HPKE-5-KE uses:
  //   - KEM:  DHKEM(X448, HKDF-SHA512)
  //   - KDF:  HKDF-SHA512
  //   - AEAD: AES-256-GCM
  //
  // The "-KE" suffix indicates Key Encryption mode, where HPKE encrypts
  // the Content Encryption Key (CEK) rather than the payload directly.
  // The CEK then encrypts the actual payload using the content encryption
  // algorithm (e.g., A256GCM).

  // Generate an X448 key pair. X448 is a Diffie-Hellman function on
  // Curve448 — it provides ~224-bit security, stronger than X25519's
  // ~128-bit level. Key generation uses cloudflare/circl because Go's
  // standard library does not include X448.
  var seed circlx448.Key
  if _, err := rand.Read(seed[:]); err != nil {
    fmt.Printf("failed to generate random seed: %s\n", err)
    return
  }

  var pub circlx448.Key
  circlx448.KeyGen(&pub, &seed)

  // Wrap the raw X448 seed into the x448mod type that implements jwx's
  // key agreement interfaces. NewPrivateKey derives the public key from
  // the seed so the private scalar and exported public JWK cannot drift.
  privKey := x448mod.NewPrivateKey(seed)

  // Import to JWK. The resulting key has kty="OKP" and crv="X448".
  // We need a JWK because jwe.Encrypt/Decrypt work with JWK keys
  // to embed the ephemeral public key in the JWE header.
  privJWK, err := jwk.Import[jwk.Key](privKey)
  if err != nil {
    fmt.Printf("failed to import private key: %s\n", err)
    return
  }

  // Derive the public JWK for encryption. In HPKE, the sender only
  // needs the recipient's public key — the KEM generates an ephemeral
  // key pair internally and includes the encapsulated key in the output.
  pubJWK, err := privJWK.PublicKey()
  if err != nil {
    fmt.Printf("failed to derive public key: %s\n", err)
    return
  }

  payload := []byte("Hello, HPKE with X448!")

  // Encrypt using HPKE-5-KE. The key encryption algorithm (HPKE-5-KE)
  // encapsulates the CEK using DHKEM(X448) + AES-256-GCM, while the
  // content encryption algorithm (A256GCM) encrypts the payload with
  // the CEK. These are independent choices — you can pair any HPKE
  // algorithm with any content encryption algorithm.
  encrypted, err := jwe.Encrypt(payload,
    jwe.WithKey(x448mod.HPKE5(), pubJWK),
    jwe.WithContentEncryption(jwa.A256GCM()),
  )
  if err != nil {
    fmt.Printf("failed to encrypt: %s\n", err)
    return
  }

  // Decrypt using the private JWK. The recipient uses their private key
  // to decapsulate the CEK from the HPKE ciphertext, then decrypts the
  // payload with the recovered CEK.
  decrypted, err := jwe.Decrypt(encrypted,
    jwe.WithKey(x448mod.HPKE5(), privJWK),
  )
  if err != nil {
    fmt.Printf("failed to decrypt: %s\n", err)
    return
  }

  fmt.Printf("%s\n", decrypted)
  // OUTPUT:
  // Hello, HPKE with X448!
}
```
source: [examples/jwe_encrypt_hpke5_example_test.go](https://github.com/jwx-go/examples/blob/v4/jwe_encrypt_hpke5_example_test.go)
<!-- END INCLUDE -->

## HPKE-6-KE (ChaCha20Poly1305)

<!-- INCLUDE(examples/jwe_encrypt_hpke6_example_test.go) -->
```go
package examples_test

import (
  "crypto/rand"
  "fmt"

  circlx448 "github.com/cloudflare/circl/dh/x448"
  "github.com/lestrrat-go/jwx/v4/jwa"
  "github.com/lestrrat-go/jwx/v4/jwe"
  "github.com/lestrrat-go/jwx/v4/jwk"

  x448mod "github.com/jwx-go/x448/v4"
)

func Example_jwe_encrypt_hpke6() {
  // HPKE-6-KE is the ChaCha20Poly1305 variant of X448 HPKE:
  //   - KEM:  DHKEM(X448, HKDF-SHA512)
  //   - KDF:  HKDF-SHA512
  //   - AEAD: ChaCha20Poly1305
  //
  // Compared to HPKE-5-KE (which uses AES-256-GCM), HPKE-6-KE is
  // preferable on platforms without AES hardware acceleration, where
  // ChaCha20Poly1305 is significantly faster in software. The security
  // level is comparable — both provide 256-bit key strength.

  // Generate an X448 key pair using cloudflare/circl.
  var seed circlx448.Key
  if _, err := rand.Read(seed[:]); err != nil {
    fmt.Printf("failed to generate random seed: %s\n", err)
    return
  }

  var pub circlx448.Key
  circlx448.KeyGen(&pub, &seed)

  // NewPrivateKey derives the public key from the seed, which avoids
  // constructing a JWK whose public and private halves disagree.
  privKey := x448mod.NewPrivateKey(seed)

  privJWK, err := jwk.Import[jwk.Key](privKey)
  if err != nil {
    fmt.Printf("failed to import private key: %s\n", err)
    return
  }

  pubJWK, err := privJWK.PublicKey()
  if err != nil {
    fmt.Printf("failed to derive public key: %s\n", err)
    return
  }

  payload := []byte("Hello, HPKE-6-KE with ChaCha20!")

  // Encrypt using HPKE-6-KE. The only difference from HPKE-5-KE is
  // the AEAD used to encrypt the CEK — ChaCha20Poly1305 instead of
  // AES-256-GCM. The API is identical; the algorithm identifier
  // controls the internal AEAD selection.
  encrypted, err := jwe.Encrypt(payload,
    jwe.WithKey(x448mod.HPKE6(), pubJWK),
    jwe.WithContentEncryption(jwa.A256GCM()),
  )
  if err != nil {
    fmt.Printf("failed to encrypt: %s\n", err)
    return
  }

  decrypted, err := jwe.Decrypt(encrypted,
    jwe.WithKey(x448mod.HPKE6(), privJWK),
  )
  if err != nil {
    fmt.Printf("failed to decrypt: %s\n", err)
    return
  }

  fmt.Printf("%s\n", decrypted)
  // OUTPUT:
  // Hello, HPKE-6-KE with ChaCha20!
}
```
source: [examples/jwe_encrypt_hpke6_example_test.go](https://github.com/jwx-go/examples/blob/v4/jwe_encrypt_hpke6_example_test.go)
<!-- END INCLUDE -->

---

# Composite Signatures (compsig)

Composite signatures pair ML-DSA (FIPS 204) with a traditional signature scheme. Both component signatures must
verify. compsig v4.1.0 implements [draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07).

> **Experimental.** Algorithm identifiers, JWK encoding, and on-wire formats may change as the draft evolves.

Import [`github.com/jwx-go/compsig/v4`](https://github.com/jwx-go/compsig) to register the composite algorithms.
It also registers pure ML-DSA-44/65/87 and Ed448 through its dependencies.

Composite keys use the `AKP` JWK type, with the algorithm in `alg`. The seven algorithms are `ML-DSA-44-ES256`,
`ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, and
`ML-DSA-87-Ed448`. The last two are deprecated and absent from draft-07; they may be removed in a future major release.

<!-- INCLUDE(examples/compsig_sign_verify_example_test.go) -->
```go
package examples_test

import (
  "fmt"

  "github.com/lestrrat-go/jwx/v4/jws"

  // Importing compsig registers seven post-quantum composite signature
  // algorithms with jwx. Each pairs ML-DSA (FIPS 204) with a traditional
  // signature scheme — ECDSA, Ed25519, or Ed448 — and a JWS verifies
  // only when both component signatures verify.
  compsig "github.com/jwx-go/compsig/v4"
)

func Example_compsig_sign_verify() {
  // Composite signatures are defined by draft-ietf-jose-pq-composite-sigs.
  // The motivation is hybrid security: an attacker would need to break
  // BOTH the post-quantum and the traditional component to forge a
  // signature, so the scheme remains secure as long as either family
  // stays unbroken.
  //
  // The seven registered algorithms are:
  //   - MLDSA44ES256()    — ML-DSA-44 + ECDSA P-256 / SHA-256
  //   - MLDSA65ES256()    — ML-DSA-65 + ECDSA P-256 / SHA-256
  //   - MLDSA65ES384()    — ML-DSA-65 + ECDSA P-384 / SHA-384
  //   - MLDSA87ES384()    — ML-DSA-87 + ECDSA P-384 / SHA-384
  //   - MLDSA44Ed25519()  — ML-DSA-44 + Ed25519
  //   - MLDSA65Ed25519()  — ML-DSA-65 + Ed25519 (deprecated)
  //   - MLDSA87Ed448()    — ML-DSA-87 + Ed448 (deprecated)
  //
  // The JWK key type is "AKP" (Algorithm Key Pair), which carries the
  // concatenated component public keys and a 32-byte seed for the
  // private key plus the traditional private key. The "alg" field is REQUIRED on AKP keys because the
  // key type alone does not determine which composite variant to use.

  alg := compsig.MLDSA65ES256()

  // Generate a composite key pair. compsig.GenerateKey internally
  // generates both the ML-DSA-65 component (via filippo.io/mldsa) and
  // the ECDSA P-256 component (via stdlib crypto/ecdsa) and bundles
  // them into a single PrivateKey.
  sk, err := compsig.GenerateKey(alg)
  if err != nil {
    fmt.Printf("failed to generate composite key: %s\n", err)
    return
  }

  payload := []byte("Hello, hybrid post-quantum world!")

  // Sign with the composite private key. compsig's init() registers a
  // jws.Signer that, for each Sign call:
  //   1. Computes raw M' = Prefix || Label || 0x00 || PH(M)
  //   2. Signs M' with the ML-DSA component
  //   3. Signs M' with the traditional component (ECDSA-DER, not r||s)
  //   4. Concatenates the two signatures (ML-DSA first, fixed-size).
  // Releases through v4.0.6 signed base64url(M') instead, so signatures
  // from those releases require an explicit legacy verification opt-in.
  signed, err := jws.Sign(payload, jws.WithKey(alg, sk))
  if err != nil {
    fmt.Printf("failed to sign payload: %s\n", err)
    return
  }

  // Verify with the public key. Verification splits the composite
  // signature at the known ML-DSA boundary and checks each component
  // against M'. Both must verify; either failure rejects the signature.
  verified, err := jws.Verify(signed, jws.WithKey(alg, sk.Public()))
  if err != nil {
    fmt.Printf("failed to verify signature: %s\n", err)
    return
  }

  fmt.Printf("%s\n", verified)
  // OUTPUT:
  // Hello, hybrid post-quantum world!
}
```
source: [examples/compsig_sign_verify_example_test.go](https://github.com/jwx-go/examples/blob/v4/compsig_sign_verify_example_test.go)
<!-- END INCLUDE -->

## Private JWKs

Since v4.1.0, ECDSA private JWKs contain a DER `ECPrivateKey` instead of the raw scalar. Old raw-scalar JWKs still
load. `PrivateKey.MarshalBinary` still uses the raw scalar; `PrivateKey.MarshalDraftBinary` uses the draft encoding.

<!-- INCLUDE(examples/compsig_export_draft_example_test.go,ref=87b0f1e149) -->
```go
package examples_test

import (
  "fmt"

  "github.com/jwx-go/compsig/v4"
)

func Example_compsig_export_draft() {
  // draft-07 adds ML-DSA-65-ES384 and uses DER for its ECDSA private key.
  alg := compsig.MLDSA65ES384()
  key, err := compsig.GenerateKey(alg)
  if err != nil {
    fmt.Printf("failed to generate key: %s\n", err)
    return
  }
  // MarshalBinary keeps the older raw scalar encoding. MarshalDraftBinary
  // returns the draft encoding also used in the private JWK's priv field.
  draft, err := key.MarshalDraftBinary()
  if err != nil {
    fmt.Printf("failed to encode key: %s\n", err)
    return
  }
  // NewPrivateKey accepts both encodings for migration of stored keys.
  restored, err := compsig.NewPrivateKey(alg, draft)
  if err != nil {
    fmt.Printf("failed to restore key: %s\n", err)
    return
  }
  fmt.Printf("same key: %t\n", key.Equal(restored))
  // OUTPUT:
  // same key: true
}
```
source: [examples/compsig_export_draft_example_test.go](https://github.com/jwx-go/examples/blob/87b0f1e149/compsig_export_draft_example_test.go)
<!-- END INCLUDE -->

## Verifying older signatures

Versions through v4.0.6 signed a base64url-encoded message representative. Version 4.1.0 signs the raw bytes and
rejects older signatures by default. Older versions cannot verify signatures from v4.1.0. The algorithm name and
public keys have not changed.

For a raw `*compsig.PublicKey`, call `AllowLegacyBase64URL()` and pass the returned key to `jws.Verify`. Verification
tries the current form first, then the old form. For `jwk.Key` verification, call
`compsig.SetLegacyBase64URLVerification(true)` instead. This setting affects the entire process. Turn it off after old
signatures have expired. Signing always uses the current form.

<!-- INCLUDE(examples/compsig_verify_legacy_example_test.go,ref=87b0f1e149) -->
```go
package examples_test

import (
  _ "embed"
  "encoding/base64"
  "encoding/json"
  "fmt"

  "github.com/jwx-go/compsig/v4"
  "github.com/lestrrat-go/jwx/v4/jws"
)

// This public key and JWS were generated by compsig v4.0.6.
//
//go:embed testdata/compsig_v406.json
var legacyCompositeFixture []byte

func Example_compsig_verify_legacy() {
  var fixture struct {
    Public string `json:"public"`
    Token  string `json:"token"`
  }
  if err := json.Unmarshal(legacyCompositeFixture, &fixture); err != nil {
    fmt.Printf("failed to decode fixture: %s\n", err)
    return
  }
  raw, err := base64.RawURLEncoding.DecodeString(fixture.Public)
  if err != nil {
    fmt.Printf("failed to decode public key: %s\n", err)
    return
  }
  alg := compsig.MLDSA65ES256()
  public, err := compsig.NewPublicKey(alg, raw)
  if err != nil {
    fmt.Printf("failed to import public key: %s\n", err)
    return
  }

  // v4.0.6 signed a different message representation. The opt-in returns
  // a copy of this raw public key that accepts old and current signatures.
  verified, err := jws.Verify([]byte(fixture.Token), jws.WithKey(alg, public.AllowLegacyBase64URL()))
  if err != nil {
    fmt.Printf("failed to verify: %s\n", err)
    return
  }
  // For jwk.Key verification, use SetLegacyBase64URLVerification instead.
  // That setting affects the whole process; turn it off when old tokens expire.
  fmt.Printf("%s\n", verified)
  // OUTPUT:
  // Legacy composite signature
}
```
source: [examples/compsig_verify_legacy_example_test.go](https://github.com/jwx-go/examples/blob/87b0f1e149/compsig_verify_legacy_example_test.go)
<!-- END INCLUDE -->

See the [module README](https://github.com/jwx-go/compsig) for details.

---

# Post-Quantum HPKE (hpkepq)

Prefer `hpkepq` for post-quantum JWE because it follows the JOSE working group's current HPKE post-quantum draft.

`hpkepq` adds post-quantum and PQ/T hybrid HPKE key encryption to JWE, following
[`draft-ietf-jose-hpke-pq-pqt-02`](https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02), the JOSE
working group's PQ draft. It uses the stdlib `crypto/hpke` package.

> **Experimental, draft-spec.** Algorithm names, key formats and messages may change before the draft becomes an RFC.

| Algorithm | HPKE KEM | KDF | AEAD |
|:----------|:---------|:----|:-----|
| `HPKE-8-KE` | MLKEM768-P256 | SHAKE256 | AES-256-GCM |
| `HPKE-9-KE` | MLKEM768-X25519 | SHAKE256 | AES-256-GCM |
| `HPKE-10-KE` | MLKEM1024-P384 | SHAKE256 | AES-256-GCM |
| `HPKE-12-KE` | ML-KEM-768 | SHAKE256 | AES-256-GCM |
| `HPKE-13-KE` | ML-KEM-1024 | SHAKE256 | AES-256-GCM |

```go
import (
    "github.com/jwx-go/hpkepq/v4"
    "github.com/lestrrat-go/jwx/v4/jwe"
)

sk, _ := hpkepq.GenerateKey(hpkepq.HPKE9KE())

encrypted, _ := jwe.Encrypt(payload, jwe.WithKey(hpkepq.HPKE9KE(), sk.PublicKey()))

decrypted, _ := jwe.Decrypt(encrypted, jwe.WithKey(hpkepq.HPKE9KE(), sk))
```

Keys use the `AKP` JWK key type, and a key works only with the algorithm in its `alg` member. `jwk.Import` converts
the module's keys to `jwk.Key`, and `jwe.WithKey` accepts either form. See
[`hpkepq_example_test.go`](https://github.com/jwx-go/hpkepq/blob/develop/v4/hpkepq_example_test.go) for a runnable example.

The module does not implement the integrated encryption algorithms (`HPKE-8`, `9`, `10`, `12`, `13`), HPKE PSK mode,
or `recipient_extra_info`. Other experimental HPKE extensions may register `HPKE-10-KE` for a different algorithm;
see the module README before combining extensions.

---

# ML-KEM

ML-KEM is a post-quantum key encapsulation mechanism standardized in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). The module implements the JWE bindings from [`draft-ietf-jose-pqc-kem-05`](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pqc-kem-05) using `crypto/mlkem`. Later revisions removed JOSE.

For post-quantum JWE, prefer HPKE via [hpkepq](#post-quantum-hpke-hpkepq): it follows the JOSE working group's HPKE
post-quantum draft. Both extensions are experimental, and their keys and messages are incompatible.

To use ML-KEM, import [`github.com/jwx-go/mlkem/v4`](https://github.com/jwx-go/mlkem) for its side effects. Keys use the `AKP` JWK key type.

```go
import (
    "crypto/mlkem"
    jwxmlkem "github.com/jwx-go/mlkem/v4"
    "github.com/lestrrat-go/jwx/v4/jwa"
    "github.com/lestrrat-go/jwx/v4/jwe"
)

dk, _ := mlkem.GenerateKey768()
ek := dk.EncapsulationKey()

encrypted, _ := jwe.Encrypt(payload,
    jwe.WithKey(jwxmlkem.MLKEM768(), ek),
    jwe.WithContentEncryption(jwa.A256GCM()),
)

decrypted, _ := jwe.Decrypt(encrypted, jwe.WithKey(jwxmlkem.MLKEM768(), dk))
```

Supported algorithms: `ML-KEM-768`, `ML-KEM-1024` (direct), and `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (key wrap variants). Raw `*mlkem.EncapsulationKey*`/`*mlkem.DecapsulationKey*` values and `jwk.Key` values are both accepted via `jwe.WithKey`. See [`examples/mlkem_encrypt_decrypt_example_test.go`](https://github.com/jwx-go/examples/blob/v4/mlkem_encrypt_decrypt_example_test.go) for a runnable example.

**JWK round-trip behavior:** `draft-ietf-jose-pqc-kem-05` defines the `priv` field as the 32-byte `d` seed only, while stdlib `crypto/mlkem` requires the full 64-byte `d || z` seed. This module stores `d` in `priv` and preserves the implicit-rejection value in a private `z` field so ML-KEM private JWKs round-trip back to the same stdlib seed. Legacy ML-KEM JWKs without `z` still import; on export, the module derives a deterministic fallback `z` from `d` and the ML-KEM parameter set so reconstructed keys remain stable across processes and restarts. See the [module README](https://github.com/jwx-go/mlkem) for details.

---

# HTTP JWK Set Retrieval (jwkfetch)

`jwkfetch` is the home for all HTTP-based JWK Set retrieval. It holds the HTTP fetch surface so the core jwx `jwk` package depends on neither `net/http` nor [`httprc`](https://github.com/lestrrat-go/httprc).

It offers two complementary types, both of which implement `jwk.Fetcher`:

- **`Client`** — one-shot HTTPS fetch. Use for ad-hoc retrievals and for `jku`-style verification where the URL comes from an untrusted JWS header.
- **`Cache`** — background-refreshed JWKS store backed by `httprc`. Use for a small, trusted set of issuer JWKS endpoints where amortizing fetch cost matters.

Both are **closed structs** constructed via functional options.

```go
import "github.com/jwx-go/jwkfetch/v4"

// --- one-shot fetch of a hard-coded / trusted-config URL ---
client := jwkfetch.NewClient()
set, err := client.Fetch(ctx, "https://issuer.example/jwks.json")

// --- one-shot fetch of a jku-header URL (untrusted source) ---
jkuClient := jwkfetch.NewClient(
    jwkfetch.WithWhitelist(
        jwkfetch.NewMapWhitelist().Add("https://issuer.example/jwks.json"),
    ),
)
_, err := jws.Verify(signed, jws.WithVerifyAuto(jkuClient))

// --- background-refreshed cache ---
cache, _ := jwkfetch.NewCache(ctx, httprc.NewClient())
_ = cache.Register(ctx, "https://issuer.example/jwks.json",
    jwkfetch.WithMinInterval(15*time.Minute),
)
// Cache also implements jwk.Fetcher:
_, err = jws.Verify(signed, jws.WithVerifyAuto(cache))
```

A `Client` built with no `WithWhitelist` permits every URL, which is the right default when the URL is a compile-time constant or comes from trusted configuration. When the URL comes from an untrusted source (typically the `jku` header of a JWS) you MUST pass `WithWhitelist` with a restrictive allowlist — jwx does not wrap the fetcher in a default-deny. A restrictive `Whitelist` is applied to the initial URL and every redirect target.

Policy options (`WithHTTPClient`, `WithMaxBodySize`, `WithParseOptions`) work for both `NewClient` and `NewCache`. `WithWhitelist` is `Client`-only — `Cache` has no `Whitelist` concept because the URLs it will ever contact are exactly the ones you passed to `Register`. Passing `WithWhitelist` to `NewCache` is a compile-time error. Per-URL knobs passed to `Cache.Register` cover refresh interval (`WithConstantInterval` / `WithMinInterval` / `WithMaxInterval`) and `WithWaitReady`.

See the [module README](https://github.com/jwx-go/jwkfetch) for the full API reference and whitelist types (`InsecureWhitelist`, `BlockAllWhitelist`, `MapWhitelist`, `RegexpWhitelist`, `WhitelistFunc`).

`RegexpWhitelist` patterns are **not** anchored for you. A naive pattern like `example\.com` matches anywhere in the URL, so it also allows `https://example.com.attacker.com/evil` and `https://attacker.com/?redirect=https://example.com` — a whitelist bypass that reopens the SSRF / key-substitution hole the whitelist was meant to close. Anchor the start with `^`, escape the dots (`\.`), and terminate the host with `/` — e.g. `^https://example\.com/`, or `^https://example\.com$` for the bare origin. Prefer `MapWhitelist` when the URL set is known up front.

---

# Filters and Introspection (jwxfilter)

`jwxfilter` provides filter and introspection helpers for the jwx object types. It was extracted from the core modules in v4 so the main jwx module can stay focused on JOSE operations (sign, verify, encrypt, decrypt, parse). If you need to project a `jwt.Token` down to its RFC 7519 claims, pluck a single field out of a `jws.Headers`, or snapshot a `jwk.Key` as a plain `map[string]any`, this is where those helpers live.

To use it, import the sub-package for the object you want to operate on.

| Package | Operates on |
|:--------|:------------|
| [`github.com/jwx-go/jwxfilter/v4`](https://github.com/jwx-go/jwxfilter) | `Filter[T any]` interface, `Mappable` interface, `AsMap` helper |
| [`github.com/jwx-go/jwxfilter/v4/jwtfilter`](https://github.com/jwx-go/jwxfilter/tree/develop/v4/jwtfilter) | `jwt.Token` (RFC 7519 claims) |
| [`github.com/jwx-go/jwxfilter/v4/jwsfilter`](https://github.com/jwx-go/jwxfilter/tree/develop/v4/jwsfilter) | `jws.Headers` (RFC 7515 header parameters) |
| [`github.com/jwx-go/jwxfilter/v4/jwefilter`](https://github.com/jwx-go/jwxfilter/tree/develop/v4/jwefilter) | `jwe.Headers` (RFC 7516 header parameters) |
| [`github.com/jwx-go/jwxfilter/v4/jwkfilter`](https://github.com/jwx-go/jwxfilter/tree/develop/v4/jwkfilter) | `jwk.Key` (RFC 7517 key parameters) |
| [`github.com/jwx-go/jwxfilter/v4/openidfilter`](https://github.com/jwx-go/jwxfilter/tree/develop/v4/openidfilter) | `openid.Token` (OpenID Connect Core 1.0 claims) |

<!-- INCLUDE(examples/jwt_filter_basic_example_test.go) -->
```go
package examples_test

import (
  "fmt"
  "time"

  "github.com/jwx-go/jwxfilter/v4/jwtfilter"
  "github.com/lestrrat-go/jwx/v4/jwt"
)

func Example_jwt_filter_basic_claims() {
  // Create a token with standard and custom claims.
  token, err := jwt.NewBuilder().
    Issuer("github.com/lestrrat-go/jwx").
    Subject("jwt_filter_example").
    Audience([]string{"developers", "users"}).
    IssuedAt(time.Unix(1234567890, 0)).
    Expiration(time.Unix(1234567890+3600, 0)).
    Claim("customClaim", "customValue").
    Claim("applicationRole", "admin").
    Claim("department", "engineering").
    Build()
  if err != nil {
    fmt.Printf("failed to build token: %s\n", err)
    return
  }

  // Filters live in the companion module github.com/jwx-go/jwxfilter/v4.
  // They were moved out of core in v4 because sign / verify / parse do
  // not depend on them. jwtfilter.ByName builds a filter that matches
  // the specified claim names; the returned jwxfilter.Filter[jwt.Token]
  // has Filter(token) and Reject(token) methods.
  customFilter := jwtfilter.ByName("customClaim", "applicationRole", "department")

  // Filter returns a fresh token containing only the matching claims.
  if _, err := customFilter.Filter(token); err != nil {
    fmt.Printf("failed to filter custom claims: %s\n", err)
    return
  }
  // Reject returns a fresh token with the matching claims removed.
  if _, err := customFilter.Reject(token); err != nil {
    fmt.Printf("failed to reject custom claims: %s\n", err)
    return
  }

  // jwtfilter.Standard() is a preset filter targeting the seven RFC 7519
  // claims (aud, exp, iat, iss, jti, nbf, sub). Filter keeps only them;
  // Reject keeps only non-standard (custom) claims.
  if _, err = jwtfilter.Standard().Filter(token); err != nil {
    fmt.Printf("failed to filter standard claims: %s\n", err)
    return
  }

  if _, err = jwtfilter.Standard().Reject(token); err != nil {
    fmt.Printf("failed to reject standard claims: %s\n", err)
    return
  }

  // OUTPUT:
}
```
source: [examples/jwt_filter_basic_example_test.go](https://github.com/jwx-go/examples/blob/v4/jwt_filter_basic_example_test.go)
<!-- END INCLUDE -->

See the [module README](https://github.com/jwx-go/jwxfilter) for the full list of filter constructors and the `AsMap` helper, and [`examples/`](https://github.com/jwx-go/examples) for `jws` / `jwe` / `jwk` counterparts (`jws_filter_basic_example_test.go`, `jwe_filter_basic_example_test.go`, `jwk_filter_basic_example_test.go`).

---

# Assembly base64 (asmbase64)

`asmbase64` replaces jwx's default `encoding/base64` implementation with the assembly-optimized [`github.com/segmentio/asm/base64`](https://github.com/segmentio/asm) encoder/decoder. On amd64 with AVX2 this is meaningfully faster for the base64url workloads that dominate JWK/JWS/JWT parsing.

Activate via a blank import — no API surface of its own:

```go
import _ "github.com/jwx-go/asmbase64/v4"
```

The import registers an optimized RawURL encoder and a decoder with automatic encoding detection via `jwx.Settings(jwx.WithBase64Encoder(...), jwx.WithBase64Decoder(...))`. All JWK, JWS, and JWT operations pick up the new backend automatically. See [`examples/jwx_asmbase64_example_test.go`](https://github.com/jwx-go/examples/blob/v4/jwx_asmbase64_example_test.go) for a runnable example.
