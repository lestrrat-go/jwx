package jwe

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/hpke"
	"github.com/lestrrat-go/jwx/v4/internal/base64"
	"github.com/lestrrat-go/jwx/v4/internal/json"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe/jwebb"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/option/v3"
)

type identHPKEPSK struct{}
type identHPKEInfo struct{}
type identHPKEPSKResolver struct{}
type identHPKEInfoResolver struct{}

type hpkeOptions struct {
	id, secret, info         []byte
	pskSet, infoSet, invalid bool
}

// WithHPKEPSK supplies a PSK and its identifier for one recipient. Both values
// must be nonempty. The option copies its arguments. On decryption the message
// must contain the same PSK identifier; base-mode messages are rejected.
// A decrypt call cannot combine this option with WithHPKEPSKResolver.
func WithHPKEPSK(id, secret []byte) WithKeySuboption {
	return &withKeySuboption{option.New(identHPKEPSK{}, hpkeOptions{id: bytes.Clone(id), secret: bytes.Clone(secret)})}
}

// WithHPKEInfo supplies optional HPKE context for one recipient. The option
// copies info. A decrypt call cannot combine this option with WithHPKEInfoResolver.
func WithHPKEInfo(info []byte) WithKeySuboption {
	return &withKeySuboption{option.New(identHPKEInfo{}, bytes.Clone(info))}
}

// HPKEPSKResolver resolves an untrusted PSK identifier during decryption.
// Its implementation must be safe for concurrent calls and must not mutate the
// returned bytes until Decrypt returns. The identifier is a copy and does not
// become authenticated until decryption succeeds.
type HPKEPSKResolver interface {
	ResolveHPKEPSK(context.Context, []byte) ([]byte, error)
}

// WithHPKEPSKResolver configures PSK lookup for decryption. It cannot be
// combined with a static WithHPKEPSK option. Base-mode messages remain allowed.
func WithHPKEPSKResolver(r HPKEPSKResolver) DecryptOption {
	return &decryptOption{option.New(identHPKEPSKResolver{}, r)}
}

// HPKEInfoResolver resolves recipient-specific HPKE context during decryption.
// Its implementation must be safe for concurrent calls and must not mutate the
// returned bytes until Decrypt returns. Recipient and message are borrowed,
// read-only values that must not be retained. Their headers are untrusted until
// decryption succeeds.
type HPKEInfoResolver interface {
	ResolveHPKEInfo(context.Context, Recipient, *Message) ([]byte, error)
}

// WithHPKEInfoResolver configures HPKE context lookup for decryption. It cannot
// be combined with a static WithHPKEInfo option.
func WithHPKEInfoResolver(r HPKEInfoResolver) DecryptOption {
	return &decryptOption{option.New(identHPKEInfoResolver{}, r)}
}

func (o hpkeOptions) validate() error {
	if o.invalid {
		return fmt.Errorf("conflicting HPKE options")
	}
	if o.pskSet && (len(o.id) == 0 || len(o.secret) == 0) {
		return fmt.Errorf("HPKE PSK and identifier must be nonempty")
	}
	return nil
}

func hpkeCirclSuite(alg string) (hpke.Suite, ecdh.Curve, error) {
	var kem hpke.KEM
	var kdf hpke.KDF
	var aead hpke.AEAD
	var curve ecdh.Curve
	switch alg {
	case "HPKE-0-KE", "HPKE-0":
		kem, kdf, aead, curve = hpke.KEM_P256_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM, ecdh.P256()
	case "HPKE-1-KE", "HPKE-1":
		kem, kdf, aead, curve = hpke.KEM_P384_HKDF_SHA384, hpke.KDF_HKDF_SHA384, hpke.AEAD_AES256GCM, ecdh.P384()
	case "HPKE-2-KE", "HPKE-2":
		kem, kdf, aead, curve = hpke.KEM_P521_HKDF_SHA512, hpke.KDF_HKDF_SHA512, hpke.AEAD_AES256GCM, ecdh.P521()
	case "HPKE-3-KE", "HPKE-3":
		kem, kdf, aead, curve = hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM, ecdh.X25519()
	case "HPKE-4-KE", "HPKE-4":
		kem, kdf, aead, curve = hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_ChaCha20Poly1305, ecdh.X25519()
	case "HPKE-7-KE", "HPKE-7":
		kem, kdf, aead, curve = hpke.KEM_P256_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM, ecdh.P256()
	default:
		return hpke.Suite{}, nil, fmt.Errorf("unsupported HPKE algorithm %q", alg)
	}
	return hpke.NewSuite(kem, kdf, aead), curve, nil
}

func hpkeSeal(alg string, key any, info, aad, plaintext []byte, o hpkeOptions) ([]byte, []byte, error) {
	suite, curve, err := hpkeCirclSuite(alg)
	if err != nil {
		return nil, nil, err
	}
	var pub *ecdh.PublicKey
	switch k := key.(type) {
	case *ecdh.PublicKey:
		pub = k
	case *ecdh.PrivateKey:
		pub = k.PublicKey()
	case *ecdsa.PublicKey:
		pub, err = k.ECDH()
	case *ecdsa.PrivateKey:
		pub, err = k.PublicKey.ECDH()
	default:
		return nil, nil, fmt.Errorf("unsupported HPKE public key %T", key)
	}
	if err != nil {
		return nil, nil, err
	}
	if pub.Curve() != curve {
		return nil, nil, fmt.Errorf("HPKE key curve mismatch")
	}
	kem, _, _ := suite.Params()
	pk, err := kem.Scheme().UnmarshalBinaryPublicKey(pub.Bytes())
	if err != nil {
		return nil, nil, err
	}
	sender, err := suite.NewSender(pk, info)
	if err != nil {
		return nil, nil, err
	}
	var enc []byte
	var sealer hpke.Sealer
	if o.pskSet {
		enc, sealer, err = sender.SetupPSK(rand.Reader, o.secret, o.id)
	} else {
		enc, sealer, err = sender.Setup(rand.Reader)
	}
	if err != nil {
		return nil, nil, err
	}
	ciphertext, err := sealer.Seal(plaintext, aad)
	return enc, ciphertext, err
}

func hpkeOpen(alg string, key any, enc, info, aad, ciphertext []byte, o hpkeOptions) ([]byte, error) {
	suite, curve, err := hpkeCirclSuite(alg)
	if err != nil {
		return nil, err
	}
	var priv *ecdh.PrivateKey
	switch k := key.(type) {
	case *ecdh.PrivateKey:
		priv = k
	case *ecdsa.PrivateKey:
		priv, err = k.ECDH()
	default:
		return nil, fmt.Errorf("unsupported HPKE private key %T", key)
	}
	if err != nil {
		return nil, err
	}
	if priv.Curve() != curve {
		return nil, fmt.Errorf("HPKE key curve mismatch")
	}
	kem, _, _ := suite.Params()
	sk, err := kem.Scheme().UnmarshalBinaryPrivateKey(priv.Bytes())
	if err != nil {
		return nil, err
	}
	receiver, err := suite.NewReceiver(sk, info)
	if err != nil {
		return nil, err
	}
	var opener hpke.Opener
	if o.pskSet {
		opener, err = receiver.SetupPSK(enc, o.secret, o.id)
	} else {
		opener, err = receiver.Setup(enc)
	}
	if err != nil {
		return nil, err
	}
	return opener.Open(ciphertext, aad)
}

func hpkeKEContext(calg string, extra []byte) []byte {
	info := append([]byte("JOSE-HPKE rcpt\xff"), []byte(calg)...)
	info = append(info, 0xff)
	return append(info, extra...)
}

func isIntegratedHPKE(alg string) bool {
	switch alg {
	case "HPKE-0", "HPKE-1", "HPKE-2", "HPKE-3", "HPKE-4", "HPKE-7":
		return true
	}
	return false
}

func (ec *encryptContext) encryptIntegrated(payload, cek []byte, protected Headers) ([]byte, error) {
	if len(ec.builders) != 1 || len(cek) != 0 || ec.contentExplicit {
		return nil, fmt.Errorf("integrated HPKE requires one recipient and no content encryption key or algorithm")
	}
	b := ec.builders[0]
	if err := b.hpke.validate(); err != nil {
		return nil, err
	}
	if isKeyAlgorithmDisabled(b.alg) {
		return nil, fmt.Errorf("HPKE algorithm is disabled")
	}
	if protected.Has(ContentEncryptionKey) || protected.Has(EncapsulatedKeyKey) {
		return nil, fmt.Errorf("integrated HPKE forbids enc and ek headers")
	}
	if protected.Has(PSKIDKey) {
		id, ok := protected.PSKID()
		if !ok || !b.hpke.pskSet || !bytes.Equal(id, b.hpke.id) {
			return nil, fmt.Errorf("conflicting HPKE PSK identifier")
		}
	}
	if existing, ok := protected.Algorithm(); ok && existing != b.alg {
		return nil, fmt.Errorf("conflicting HPKE algorithm")
	}
	if b.headers != nil {
		if b.headers.Has(ContentEncryptionKey) || b.headers.Has(EncapsulatedKeyKey) || b.headers.Has(PSKIDKey) || b.headers.Has(AlgorithmKey) {
			return nil, fmt.Errorf("invalid integrated recipient headers")
		}
		if err := b.headers.Copy(protected); err != nil {
			return nil, err
		}
	}
	if err := protected.Set(AlgorithmKey, b.alg); err != nil {
		return nil, err
	}
	if b.hpke.pskSet {
		if err := protected.Set(PSKIDKey, b.hpke.id); err != nil {
			return nil, err
		}
	}
	if ec.compression != jwa.NoCompress() {
		var err error
		payload, err = compress(payload)
		if err != nil {
			return nil, err
		}
		if err := protected.Set(CompressionKey, ec.compression); err != nil {
			return nil, err
		}
	}
	key := b.key
	if jkey, ok := key.(jwk.Key); ok {
		if kid, ok := jkey.KeyID(); ok && kid != "" {
			if current, exists := protected.KeyID(); exists && current != kid {
				return nil, fmt.Errorf("conflicting key identifier")
			}
			if err := protected.Set(KeyIDKey, kid); err != nil {
				return nil, err
			}
		}
		var err error
		key, err = jwk.Export[any](jkey)
		if err != nil {
			return nil, err
		}
	}
	if _, ok := key.(KeyEncrypter); ok {
		return nil, fmt.Errorf("custom key encrypter does not support integrated HPKE")
	}
	encoded, err := protected.Encode()
	if err != nil {
		return nil, err
	}
	aad := concatAAD(encoded, base64.Encode(ec.authenticatedData))
	enc, ciphertext, err := hpkeSeal(b.alg.String(), key, b.hpke.info, aad, payload, b.hpke)
	if err != nil {
		return nil, err
	}
	if ec.format == fmtCompact {
		return jwebb.JoinCompact(base64.DefaultEncoder(), encoded, enc, nil, ciphertext, nil), nil
	}
	v := struct {
		Protected    string `json:"protected"`
		EncryptedKey string `json:"encrypted_key"`
		Ciphertext   string `json:"ciphertext"`
		AAD          string `json:"aad,omitempty"`
	}{string(encoded), string(base64.Encode(enc)), string(base64.Encode(ciphertext)), string(base64.Encode(ec.authenticatedData))}
	if ec.format == fmtJSONPretty {
		return json.MarshalIndent(v, "", "  ")
	}
	return json.Marshal(v)
}

func (dc *decryptContext) decryptIntegrated(msg *Message, alg jwa.KeyEncryptionAlgorithm, key any, recipient Recipient, protected Headers, aad, encoded []byte, o hpkeOptions) ([]byte, error) {
	palg, ok := protected.Algorithm()
	if !ok || palg != alg || protected.Has(ContentEncryptionKey) || protected.Has(EncapsulatedKeyKey) ||
		len(msg.recipients) != 1 || len(msg.initializationVector) != 0 || len(msg.tag) != 0 || dc.cek != nil {
		return nil, fmt.Errorf("invalid integrated HPKE message")
	}
	if recipient.Headers().Has(EncapsulatedKeyKey) {
		return nil, fmt.Errorf("integrated HPKE forbids ek")
	}
	if !msg.compact && (recipient.Headers().Has(AlgorithmKey) || recipient.Headers().Has(PSKIDKey) || recipient.Headers().Has(ContentEncryptionKey)) {
		return nil, fmt.Errorf("integrated HPKE requires alg and psk_id in protected headers")
	}
	if msg.unprotectedHeaders != nil && (msg.unprotectedHeaders.Has(AlgorithmKey) || msg.unprotectedHeaders.Has(PSKIDKey) || msg.unprotectedHeaders.Has(ContentEncryptionKey) || msg.unprotectedHeaders.Has(EncapsulatedKeyKey)) {
		return nil, fmt.Errorf("invalid integrated HPKE shared headers")
	}
	if _, ok := key.(KeyDecrypter); ok {
		return nil, fmt.Errorf("custom key decrypter does not support integrated HPKE")
	}
	if err := o.validate(); err != nil {
		return nil, err
	}
	if dc.infoResolver != nil {
		info, err := dc.infoResolver.ResolveHPKEInfo(dc.ctx, recipient, msg)
		if err != nil {
			return nil, fmt.Errorf("HPKE info lookup failed")
		}
		o.info = bytes.Clone(info)
	}
	id, present := protected.PSKID()
	if protected.Has(PSKIDKey) && (!present || len(id) == 0) {
		return nil, fmt.Errorf("invalid HPKE PSK identifier")
	}
	if present && !o.pskSet && dc.pskResolver != nil {
		secret, err := dc.pskResolver.ResolveHPKEPSK(dc.ctx, bytes.Clone(id))
		if err != nil || len(secret) == 0 {
			return nil, fmt.Errorf("HPKE PSK lookup failed")
		}
		o.id, o.secret, o.pskSet = bytes.Clone(id), bytes.Clone(secret), true
	}
	if present != o.pskSet || (present && !bytes.Equal(id, o.id)) {
		return nil, fmt.Errorf("HPKE PSK identifier mismatch or missing credentials")
	}
	plaintext, err := hpkeOpen(alg.String(), key, recipient.EncryptedKey(), o.info, concatAAD(encoded, aad), msg.cipherText, o)
	if err != nil {
		return nil, fmt.Errorf("integrated HPKE decryption failed: %w", err)
	}
	if v, ok := protected.Compression(); ok && v == jwa.Deflate() {
		return uncompress(plaintext, dc.maxDecompressBufferSize)
	}
	return plaintext, nil
}
