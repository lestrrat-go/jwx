package jwe

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"fmt"
	"slices"

	"github.com/lestrrat-go/jwx/v4/internal/base64"
	"github.com/lestrrat-go/jwx/v4/internal/json"
	"github.com/lestrrat-go/jwx/v4/internal/pool"
	"github.com/lestrrat-go/jwx/v4/internal/tokens"
)

// NewRecipient creates a Recipient object
func NewRecipient() Recipient {
	return &stdRecipient{
		headers: NewHeaders(),
	}
}

func (r *stdRecipient) SetHeaders(h Headers) error {
	r.headers = h
	return nil
}

func (r *stdRecipient) SetEncryptedKey(v []byte) error {
	r.encryptedKey = v
	return nil
}

func (r *stdRecipient) Headers() Headers {
	return r.headers
}

func (r *stdRecipient) EncryptedKey() []byte {
	return r.encryptedKey
}

type recipientMarshalProxy struct {
	Headers      Headers `json:"header"`
	EncryptedKey string  `json:"encrypted_key"`
}

func (r *stdRecipient) UnmarshalJSON(buf []byte) error {
	var proxy recipientMarshalProxy
	proxy.Headers = NewHeaders()
	if err := json.Unmarshal(buf, &proxy); err != nil {
		return fmt.Errorf(`failed to unmarshal json into recipient: %w`, err)
	}

	r.headers = proxy.Headers
	var fields struct {
		Header json.RawMessage `json:"header"`
	}
	if err := json.Unmarshal(buf, &fields); err != nil {
		return err
	}
	if len(fields.Header) > 0 {
		var err error
		r.wireNames, err = headerWireNames(fields.Header)
		if err != nil {
			return err
		}
	}
	decoded, err := base64.DecodeString(proxy.EncryptedKey)
	if err != nil {
		return fmt.Errorf(`failed to decode "encrypted_key": %w`, err)
	}
	r.encryptedKey = decoded
	return nil
}

func (r *stdRecipient) MarshalJSON() ([]byte, error) {
	buf := pool.BytesBuffer().Get()
	defer pool.BytesBuffer().Put(buf)

	buf.WriteString(`{"header":`)
	hdrbuf, err := json.Marshal(r.headers)
	if err != nil {
		return nil, fmt.Errorf(`failed to marshal recipient header: %w`, err)
	}
	buf.Write(hdrbuf)
	buf.WriteString(`,"encrypted_key":"`)
	buf.WriteString(base64.EncodeToString(r.encryptedKey))
	buf.WriteString(`"}`)

	ret := bytes.Clone(buf.Bytes())
	return ret, nil
}

// NewMessage creates a new message
func NewMessage() *Message {
	return &Message{}
}

func (m *Message) AuthenticatedData() []byte {
	return m.authenticatedData
}

func (m *Message) CipherText() []byte {
	return m.cipherText
}

func (m *Message) InitializationVector() []byte {
	return m.initializationVector
}

func (m *Message) Tag() []byte {
	return m.tag
}

func (m *Message) ProtectedHeaders() Headers {
	return m.protectedHeaders
}

func (m *Message) Recipients() []Recipient {
	return m.recipients
}

func (m *Message) UnprotectedHeaders() Headers {
	return m.unprotectedHeaders
}

const (
	AuthenticatedDataKey    = "aad"
	CipherTextKey           = "ciphertext"
	CountKey                = "p2c"
	InitializationVectorKey = "iv"
	ProtectedHeadersKey     = "protected"
	RecipientsKey           = "recipients"
	SaltKey                 = "p2s"
	TagKey                  = "tag"
	UnprotectedHeadersKey   = "unprotected"
	HeadersKey              = "header"
	EncryptedKeyKey         = "encrypted_key"
)

func (m *Message) Set(k string, v any) error {
	switch k {
	case AuthenticatedDataKey:
		buf, ok := v.([]byte)
		if !ok {
			return fmt.Errorf(`invalid value %T for %s key`, v, AuthenticatedDataKey)
		}
		m.authenticatedData = buf
	case CipherTextKey:
		buf, ok := v.([]byte)
		if !ok {
			return fmt.Errorf(`invalid value %T for %s key`, v, CipherTextKey)
		}
		m.cipherText = buf
	case InitializationVectorKey:
		buf, ok := v.([]byte)
		if !ok {
			return fmt.Errorf(`invalid value %T for %s key`, v, InitializationVectorKey)
		}
		m.initializationVector = buf
	case ProtectedHeadersKey:
		cv, ok := v.(Headers)
		if !ok {
			return fmt.Errorf(`invalid value %T for %s key`, v, ProtectedHeadersKey)
		}
		m.protectedHeaders = cv
	case RecipientsKey:
		cv, ok := v.([]Recipient)
		if !ok {
			return fmt.Errorf(`invalid value %T for %s key`, v, RecipientsKey)
		}
		m.recipients = cv
	case TagKey:
		buf, ok := v.([]byte)
		if !ok {
			return fmt.Errorf(`invalid value %T for %s key`, v, TagKey)
		}
		m.tag = buf
	case UnprotectedHeadersKey:
		cv, ok := v.(Headers)
		if !ok {
			return fmt.Errorf(`invalid value %T for %s key`, v, UnprotectedHeadersKey)
		}
		m.unprotectedHeaders = cv
	default:
		if m.unprotectedHeaders == nil {
			m.unprotectedHeaders = NewHeaders()
		}
		return m.unprotectedHeaders.Set(k, v)
	}
	return nil
}

type messageMarshalProxy struct {
	AuthenticatedData    string            `json:"aad,omitempty"`
	CipherText           *string           `json:"ciphertext"`
	InitializationVector string            `json:"iv,omitempty"`
	ProtectedHeaders     json.RawMessage   `json:"protected"`
	Recipients           []json.RawMessage `json:"recipients,omitempty"`
	Tag                  string            `json:"tag,omitempty"`
	UnprotectedHeaders   Headers           `json:"unprotected,omitempty"`

	// For flattened structure. Headers is NOT a Headers type,
	// so that we can detect its presence by checking proxy.Headers != nil
	Headers      json.RawMessage `json:"header,omitempty"`
	EncryptedKey string          `json:"encrypted_key,omitempty"`
}

type jsonKV struct {
	Key   string
	Value string
}

func marshalField(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (m *Message) MarshalJSON() ([]byte, error) {
	// This is slightly convoluted, but we need to encode the
	// protected headers, so we do it by hand
	buf := pool.BytesBuffer().Get()
	defer pool.BytesBuffer().Put(buf)

	var fields []jsonKV

	// Ciphertext is required even when an AEAD encrypts an empty plaintext.
	cipherText, err := marshalField(base64.EncodeToString(m.CipherText()))
	if err != nil {
		return nil, fmt.Errorf(`failed to encode %s field: %w`, CipherTextKey, err)
	}
	fields = append(fields, jsonKV{Key: CipherTextKey, Value: cipherText})

	if iv := m.InitializationVector(); len(iv) > 0 {
		v, err := marshalField(base64.EncodeToString(iv))
		if err != nil {
			return nil, fmt.Errorf(`failed to encode %s field: %w`, InitializationVectorKey, err)
		}
		fields = append(fields, jsonKV{Key: InitializationVectorKey, Value: v})
	}

	if h := m.ProtectedHeaders(); h != nil {
		v, err := h.Encode()
		if err != nil {
			return nil, fmt.Errorf(`failed to encode protected headers: %w`, err)
		}

		if len(v) > 2 { // '{}'
			fields = append(fields, jsonKV{
				Key:   ProtectedHeadersKey,
				Value: fmt.Sprintf("%q", v),
			})
		}
	}

	if aad := m.AuthenticatedData(); len(aad) > 0 {
		// RFC 7516 §7.2.1: the "aad" member is BASE64URL(JWE AAD) — the
		// external Additional Authenticated Data on its own. The protected
		// header is prepended to the AAD only when building the AEAD input
		// (concatAAD, in the encrypt/decrypt paths), never in the serialized
		// member. Encode to a base64url string like the ciphertext/iv/tag
		// members above so marshalField does not base64-encode the raw bytes
		// a second time (which also used the padded std alphabet).
		v, err := marshalField(base64.EncodeToString(aad))
		if err != nil {
			return nil, fmt.Errorf(`failed to encode %s field: %w`, AuthenticatedDataKey, err)
		}
		fields = append(fields, jsonKV{Key: AuthenticatedDataKey, Value: v})
	}

	if recipients := m.Recipients(); len(recipients) > 0 {
		var wireRecipients []Recipient
		for i, r := range recipients {
			synthetic, ok := r.(*stdRecipient)
			if !ok || !synthetic.synthetic {
				continue
			}
			if err := m.validateSyntheticRecipient(synthetic); err != nil {
				return nil, err
			}
			if len(recipients) > 1 {
				if wireRecipients == nil {
					wireRecipients = slices.Clone(recipients)
				}
				wireRecipients[i] = &stdRecipient{headers: NewHeaders(), encryptedKey: synthetic.encryptedKey}
			}
		}
		if len(recipients) == 1 { // Use flattened format
			if hdrs := recipients[0].Headers(); hdrs != nil {
				var skipHeaders bool
				if recipient, ok := recipients[0].(*stdRecipient); ok && recipient.synthetic {
					skipHeaders = true
				}
				if zeroer, ok := hdrs.(isZeroer); ok {
					if zeroer.isZero() {
						skipHeaders = true
					}
				}

				if !skipHeaders {
					v, err := marshalField(hdrs)
					if err != nil {
						return nil, fmt.Errorf(`failed to encode %s field: %w`, HeadersKey, err)
					}
					fields = append(fields, jsonKV{Key: HeadersKey, Value: v})
				}
			}

			if ek := recipients[0].EncryptedKey(); len(ek) > 0 {
				v, err := marshalField(base64.EncodeToString(ek))
				if err != nil {
					return nil, fmt.Errorf(`failed to encode %s field: %w`, EncryptedKeyKey, err)
				}
				fields = append(fields, jsonKV{Key: EncryptedKeyKey, Value: v})
			}
		} else {
			if wireRecipients != nil {
				recipients = wireRecipients
			}
			v, err := marshalField(recipients)
			if err != nil {
				return nil, fmt.Errorf(`failed to encode %s field: %w`, RecipientsKey, err)
			}
			fields = append(fields, jsonKV{Key: RecipientsKey, Value: v})
		}
	}

	if tag := m.Tag(); len(tag) > 0 {
		v, err := marshalField(base64.EncodeToString(tag))
		if err != nil {
			return nil, fmt.Errorf(`failed to encode %s field: %w`, TagKey, err)
		}
		fields = append(fields, jsonKV{Key: TagKey, Value: v})
	}

	if h := m.UnprotectedHeaders(); h != nil {
		unprotected, err := json.Marshal(h)
		if err != nil {
			return nil, fmt.Errorf(`failed to encode unprotected headers: %w`, err)
		}

		if len(unprotected) > 2 {
			fields = append(fields, jsonKV{
				Key:   UnprotectedHeadersKey,
				Value: string(unprotected),
			})
		}
	}

	slices.SortFunc(fields, func(a, b jsonKV) int {
		return cmp.Compare(a.Key, b.Key)
	})
	buf.Reset()
	fmt.Fprintf(buf, `{`)
	for i, kv := range fields {
		if i > 0 {
			fmt.Fprintf(buf, `,`)
		}
		fmt.Fprintf(buf, `%q:%s`, kv.Key, kv.Value)
	}
	fmt.Fprintf(buf, `}`)

	ret := bytes.Clone(buf.Bytes())
	return ret, nil
}

func (m *Message) validateSyntheticRecipient(r *stdRecipient) error {
	if m.protectedHeaders == nil || r.headers == nil {
		return fmt.Errorf(`synthetic recipient headers differ from protected headers`)
	}
	projection, err := m.protectedHeaders.Clone()
	if err != nil {
		return fmt.Errorf(`failed to clone protected headers: %w`, err)
	}
	if err := projection.Remove(ContentEncryptionKey); err != nil {
		return err
	}
	want, err := json.Marshal(projection)
	if err != nil {
		return err
	}
	got, err := json.Marshal(r.headers)
	if err != nil {
		return err
	}
	wantJSON, gotJSON := jsontext.Value(want), jsontext.Value(got)
	if err := wantJSON.Format(jsontext.ReorderRawObjects(true)); err != nil {
		return err
	}
	if err := gotJSON.Format(jsontext.ReorderRawObjects(true)); err != nil {
		return err
	}
	if !bytes.Equal(wantJSON, gotJSON) {
		return fmt.Errorf(`synthetic recipient headers differ from protected headers`)
	}
	return nil
}

func (m *Message) UnmarshalJSON(buf []byte) error {
	m.recipients = nil
	m.protectedHeaderNames = nil
	m.unprotectedHeaderNames = nil
	m.unprotectedHeaders = nil
	m.rawProtectedHeaders = nil
	var proxy messageMarshalProxy
	proxy.UnprotectedHeaders = NewHeaders()

	if err := json.Unmarshal(buf, &proxy); err != nil {
		return fmt.Errorf(`failed to unmashal JSON into message: %w`, err)
	}

	// The "recipients" array is still raw JSON here, so a message over the
	// limit is rejected before the protected header or any recipient is
	// decoded. The flattened form ignores the array, so the limit does not
	// apply to it.
	flattened := proxy.Headers != nil || len(proxy.EncryptedKey) > 0
	if !flattened {
		maxR := int(maxRecipients.Load())
		if m.hasMaxRecipients {
			maxR = m.maxRecipients
		}
		if maxR > 0 && len(proxy.Recipients) > maxR {
			return fmt.Errorf(`too many recipients in JWE message (%d > %d)`, len(proxy.Recipients), maxR)
		}
	}

	// Get the string value
	var protectedHeadersStr string
	if len(proxy.ProtectedHeaders) > 0 {
		if err := json.Unmarshal(proxy.ProtectedHeaders, &protectedHeadersStr); err != nil {
			return fmt.Errorf(`failed to decode protected headers (1): %w`, err)
		}
	}

	// It's now in _quoted_ base64 string. Decode it
	protectedHeadersRaw, err := base64.DecodeString(protectedHeadersStr)
	if err != nil {
		return fmt.Errorf(`failed to base64 decoded protected headers buffer: %w`, err)
	}
	if len(proxy.ProtectedHeaders) > 0 && len(protectedHeadersRaw) == 0 {
		return fmt.Errorf(`failed to decode protected headers (2): empty header`)
	}

	h := NewHeaders()
	if len(protectedHeadersRaw) > 0 {
		if err := json.Unmarshal(protectedHeadersRaw, h); err != nil {
			return fmt.Errorf(`failed to decode protected headers (2): %w`, err)
		}
	}
	var rawFields struct {
		Unprotected json.RawMessage `json:"unprotected"`
	}
	if err := json.Unmarshal(buf, &rawFields); err != nil {
		return err
	}
	if len(rawFields.Unprotected) > 0 {
		m.unprotectedHeaderNames, err = headerWireNames(rawFields.Unprotected)
		if err != nil {
			return err
		}
	}

	// if this were a flattened message, we would see a "header" and "ciphertext"
	// field. TODO: do both of these conditions need to meet, or just one?
	if flattened {
		recipient := &stdRecipient{headers: NewHeaders()}

		// `"headers"` could be empty. If that's the case, just skip the
		// following unmarshaling step
		if proxy.Headers != nil {
			hdrs := NewHeaders()
			if err := json.Unmarshal(proxy.Headers, hdrs); err != nil {
				return fmt.Errorf(`failed to decode headers field: %w`, err)
			}

			if err := recipient.SetHeaders(hdrs); err != nil {
				return fmt.Errorf(`failed to set new headers: %w`, err)
			}
			recipient.wireNames, err = headerWireNames(proxy.Headers)
			if err != nil {
				return err
			}
		}

		if v := proxy.EncryptedKey; len(v) > 0 {
			buf, err := base64.DecodeString(v)
			if err != nil {
				return fmt.Errorf(`failed to decode encrypted key: %w`, err)
			}
			if err := recipient.SetEncryptedKey(buf); err != nil {
				return fmt.Errorf(`failed to set encrypted key: %w`, err)
			}
		}

		m.recipients = append(m.recipients, recipient)
	} else {
		for i, recipientbuf := range proxy.Recipients {
			recipient := NewRecipient()
			if err := json.Unmarshal(recipientbuf, recipient); err != nil {
				return fmt.Errorf(`failed to decode recipient at index %d: %w`, i, err)
			}

			m.recipients = append(m.recipients, recipient)
		}
	}

	if src := proxy.AuthenticatedData; len(src) > 0 {
		v, err := base64.DecodeString(src)
		if err != nil {
			return fmt.Errorf(`failed to decode "aad": %w`, err)
		}
		m.authenticatedData = v
	}

	// RFC 7516 §7.2 requires a ciphertext member, but AES-GCM may produce
	// empty ciphertext for empty plaintext. Distinguish an empty string
	// from an absent or null member. IV and tag must remain non-empty.
	if proxy.CipherText == nil {
		return fmt.Errorf(`missing or null "ciphertext" field`)
	}
	ctbuf, err := base64.DecodeString(*proxy.CipherText)
	if err != nil {
		return fmt.Errorf(`failed to decode "ciphertext": %w`, err)
	}
	m.cipherText = ctbuf

	if len(proxy.InitializationVector) == 0 {
		return fmt.Errorf(`missing or empty "iv" field`)
	}
	ivbuf, err := base64.DecodeString(proxy.InitializationVector)
	if err != nil {
		return fmt.Errorf(`failed to decode "iv": %w`, err)
	}
	m.initializationVector = ivbuf

	if len(proxy.Tag) == 0 {
		return fmt.Errorf(`missing or empty "tag" field`)
	}
	tagbuf, err := base64.DecodeString(proxy.Tag)
	if err != nil {
		return fmt.Errorf(`failed to decode "tag": %w`, err)
	}
	m.tag = tagbuf

	m.protectedHeaders = h
	if m.storeProtectedHeaders {
		// this is later used for decryption
		m.rawProtectedHeaders = []byte(protectedHeadersStr)
	}

	if iz, ok := proxy.UnprotectedHeaders.(isZeroer); ok {
		if !iz.isZero() {
			m.unprotectedHeaders = proxy.UnprotectedHeaders
		}
	}

	if len(m.recipients) == 0 {
		if err := m.makeDummyRecipient(proxy.EncryptedKey, m.protectedHeaders); err != nil {
			return fmt.Errorf(`failed to setup recipient: %w`, err)
		}
	}
	needsNames := len(m.unprotectedHeaderNames) > 0
	for _, recipient := range m.recipients {
		if r, ok := recipient.(*stdRecipient); ok && len(r.wireNames) > 0 {
			needsNames = true
			break
		}
	}
	if needsNames && len(protectedHeadersRaw) > 0 {
		m.protectedHeaderNames, err = headerWireNames(protectedHeadersRaw)
		if err != nil {
			return err
		}
	}

	return nil
}

func (m *Message) makeDummyRecipient(enckeybuf string, protected Headers) error {
	// Recipients in this case should not contain the content encryption key,
	// so move that out
	hdrs, err := protected.Clone()
	if err != nil {
		return fmt.Errorf(`failed to clone headers: %w`, err)
	}

	if err := hdrs.Remove(ContentEncryptionKey); err != nil {
		return fmt.Errorf(`failed to remove %#v from public header: %w`, ContentEncryptionKey, err)
	}

	enckey, err := base64.DecodeString(enckeybuf)
	if err != nil {
		return fmt.Errorf(`failed to decode encrypted key: %w`, err)
	}

	if err := m.Set(RecipientsKey, []Recipient{
		&stdRecipient{
			headers:      hdrs,
			encryptedKey: enckey,
			synthetic:    true,
		},
	}); err != nil {
		return fmt.Errorf(`failed to set %s: %w`, RecipientsKey, err)
	}
	return nil
}

// Compact generates a JWE message in compact serialization format from a
// `*jwe.Message` object. The object contain exactly one recipient, or
// an error is returned.
//
// This function currently does not take any options, but the function
// signature contains `options` for possible future expansion of the API
func Compact(m *Message, _ ...CompactOption) ([]byte, error) {
	if len(m.recipients) != 1 {
		return nil, fmt.Errorf(`wrong number of recipients for compact serialization`)
	}

	recipient := m.recipients[0]

	// The protected header must be a merge between the message-wide
	// protected header AND the recipient header

	// There's something wrong if m.protectedHeaders is nil, but
	// it could happen
	if m.protectedHeaders == nil {
		return nil, fmt.Errorf(`invalid protected header`)
	}

	hcopy, err := m.protectedHeaders.Clone()
	if err != nil {
		return nil, fmt.Errorf(`failed to copy protected header: %w`, err)
	}
	hcopy, err = hcopy.Merge(m.unprotectedHeaders)
	if err != nil {
		return nil, fmt.Errorf(`failed to merge unprotected header: %w`, err)
	}
	hcopy, err = hcopy.Merge(recipient.Headers())
	if err != nil {
		return nil, fmt.Errorf(`failed to merge recipient header: %w`, err)
	}

	protected, err := hcopy.Encode()
	if err != nil {
		return nil, fmt.Errorf(`failed to encode header: %w`, err)
	}

	encryptedKey := base64.Encode(recipient.EncryptedKey())
	iv := base64.Encode(m.initializationVector)
	cipher := base64.Encode(m.cipherText)
	tag := base64.Encode(m.tag)

	buf := pool.BytesBuffer().Get()
	defer pool.BytesBuffer().Put(buf)

	buf.Grow(len(protected) + len(encryptedKey) + len(iv) + len(cipher) + len(tag) + 4)
	buf.Write(protected)
	buf.WriteByte(tokens.Period)
	buf.Write(encryptedKey)
	buf.WriteByte(tokens.Period)
	buf.Write(iv)
	buf.WriteByte(tokens.Period)
	buf.Write(cipher)
	buf.WriteByte(tokens.Period)
	buf.Write(tag)

	result := bytes.Clone(buf.Bytes())
	return result, nil
}
