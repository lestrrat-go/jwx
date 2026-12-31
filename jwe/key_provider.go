package jwe

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe/jwebb"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

// KeyProvider is responsible for providing key(s) to encrypt or decrypt a payload.
// Multiple `jwe.KeyProvider`s can be passed to `jwe.Encrypt()` or `jwe.Decrypt()`
//
// `jwe.Encrypt()` can only accept static key providers via `jwe.WithKey()`,
// while `jwe.Decrypt()` can accept `jwe.WithKey()`, `jwe.WithKeySet()`,
// and `jwe.WithKeyProvider()`.
//
// Understanding how this works is crucial to learn how this package works.
// Here we will use `jwe.Decrypt()` as an example to show how the `KeyProvider`
// works.
//
// `jwe.Encrypt()` is straightforward: the content encryption key is encrypted
// using the provided keys, and JWS recipient objects are created for each.
//
// `jwe.Decrypt()` is a bit more involved, because there are cases you
// will want to compute/deduce/guess the keys that you would like to
// use for decryption.
//
// The first thing that `jwe.Decrypt()` needs to do is to collect the
// KeyProviders from the option list that the user provided (presented in pseudocode):
//
//	keyProviders := filterKeyProviders(options)
//
// Then, remember that a JWE message may contain multiple recipients in the
// message. For each recipient, we call on the KeyProviders to give us
// the key(s) to use on this CEK:
//
//	for r in msg.Recipients {
//	  for kp in keyProviders {
//	    kp.FetchKeys(ctx, sink, r, msg)
//	    ...
//	  }
//	}
//
// The `sink` argument passed to the KeyProvider is a temporary storage
// for the keys (either a jwk.Key or a "raw" key). The `KeyProvider`
// is responsible for sending keys into the `sink`.
//
// When called, the `KeyProvider` created by `jwe.WithKey()` sends the same key,
// `jwe.WithKeySet()` sends keys that match a particular `kid` and declare an `alg`,
// and finally `jwe.WithKeyProvider()` allows you to execute arbitrary
// logic to provide keys. If you are providing a custom `KeyProvider`,
// you should execute the necessary checks or retrieval of keys, and
// then send the key(s) to the sink:
//
// Decryption passes the original split headers to custom providers. Inspect
// the protected, shared unprotected, and recipient headers as needed. The
// algorithm sent to the sink must match the resolved message algorithm.
// Shared and recipient headers are not authenticated by the content tag.
//
//	sink.Key(alg, key)
//
// These keys are then retrieved and tried for each recipient, until
// a match is found:
//
//	keys := sink.Keys()
//	for key in keys {
//	  if decryptJWEKey(recipient.EncryptedKey(), key) {
//	    return OK
//	  }
//	}
type KeyProvider interface {
	FetchKeys(context.Context, KeySink, Recipient, *Message) error
}

// KeySink is a data storage where `jwe.KeyProvider` objects should
// send their keys to.
type KeySink interface {
	Key(jwa.KeyEncryptionAlgorithm, any)
}

type algKeyPair struct {
	alg jwa.KeyAlgorithm
	key any
}

type algKeySink struct {
	mu   sync.Mutex
	list []algKeyPair
}

func (s *algKeySink) Key(alg jwa.KeyEncryptionAlgorithm, key any) {
	s.mu.Lock()
	s.list = append(s.list, algKeyPair{alg, key})
	s.mu.Unlock()
}

type staticKeyProvider struct {
	alg jwa.KeyEncryptionAlgorithm
	key any
}

func (kp *staticKeyProvider) FetchKeys(_ context.Context, sink KeySink, _ Recipient, _ *Message) error {
	sink.Key(kp.alg, kp.key)
	return nil
}

var muAlgKeyTypes sync.RWMutex

// algKeyTypes maps the name of a key encryption algorithm to the key types it
// can be used with. WithInferAlgorithmFromKey(true) reads it. "dir" and PBES2
// are absent because they are never taken from the message.
var algKeyTypes = make(map[string][]jwa.KeyType)

func init() {
	for kty, algs := range map[jwa.KeyType][]jwa.KeyEncryptionAlgorithm{
		jwa.RSA():      {jwa.RSA1_5(), jwa.RSA_OAEP(), jwa.RSA_OAEP_256(), jwa.RSA_OAEP_384(), jwa.RSA_OAEP_512()},
		jwa.EC():       {jwa.ECDH_ES(), jwa.ECDH_ES_A128KW(), jwa.ECDH_ES_A192KW(), jwa.ECDH_ES_A256KW(), jwa.HPKE_0_KE(), jwa.HPKE_1_KE(), jwa.HPKE_2_KE(), jwa.HPKE_7_KE()},
		jwa.OKP():      {jwa.ECDH_ES(), jwa.ECDH_ES_A128KW(), jwa.ECDH_ES_A192KW(), jwa.ECDH_ES_A256KW(), jwa.HPKE_3_KE(), jwa.HPKE_4_KE()},
		jwa.OctetSeq(): {jwa.A128KW(), jwa.A192KW(), jwa.A256KW(), jwa.A128GCMKW(), jwa.A192GCMKW(), jwa.A256GCMKW()},
	} {
		for _, alg := range algs {
			if err := RegisterAlgorithmForKeyType(kty, alg); err != nil {
				panic(fmt.Sprintf("jwe: failed to register builtin algorithm for key type: %s", err))
			}
		}
	}
}

// RegisterAlgorithmForKeyType registers an additional algorithm as valid for
// the given key type. This is used internally to register the builtin
// algorithms, and can also be called from external modules that provide
// support for additional algorithms.
//
// Registering an algorithm here lets [Decrypt] take it from the message for a
// key of that type that has no "alg" member, when the caller passes
// jwe.WithKeySet(set, jwe.WithInferAlgorithmFromKey(true)). It does not affect
// [WithKey] or keys that declare "alg". "dir" and PBES2 algorithms are never
// taken from the message, even if they are registered here. "dir" uses the key
// to encrypt the content itself, even if it was meant only to wrap other keys.
// PBES2 treats the key as a password, and the message sets how much hashing
// work is done.
//
// Algorithms registered through [jwebb.RegisterMLKEMAlgorithm] and
// [jwebb.RegisterMLKEMDirectAlgorithm] fit AKP keys without a call to this
// function, and those registered through [jwebb.RegisterHPKEAlgorithm] fit EC,
// OKP, and AKP keys. Calling this function for such an algorithm replaces
// that default with the registered key types.
//
// The error return is reserved for future validation. The current
// implementation always returns nil, but callers — especially extension
// modules calling this from init() — must check the return value and panic
// on failure to stay forward-compatible.
func RegisterAlgorithmForKeyType(kty jwa.KeyType, alg jwa.KeyEncryptionAlgorithm) error {
	muAlgKeyTypes.Lock()
	defer muAlgKeyTypes.Unlock()
	name := alg.String()
	if !slices.Contains(algKeyTypes[name], kty) {
		algKeyTypes[name] = append(algKeyTypes[name], kty)
	}
	return nil
}

// algorithmFitsKeyType reports whether alg can be used with keys of type kty.
// It looks at the key type only. A key on an unsuitable curve or of the wrong
// size passes here and fails during decryption.
func algorithmFitsKeyType(alg string, kty jwa.KeyType) bool {
	muAlgKeyTypes.RLock()
	ktys, ok := algKeyTypes[alg]
	fits := slices.Contains(ktys, kty)
	muAlgKeyTypes.RUnlock()
	if ok {
		return fits
	}

	// Extension modules may register an algorithm family with jwebb only.
	switch {
	case jwebb.IsMLKEM(alg) || jwebb.IsMLKEMDirect(alg):
		return kty == jwa.AKP()
	case jwebb.IsHPKE(alg):
		return kty == jwa.EC() || kty == jwa.OKP() || kty == jwa.AKP()
	default:
		return false
	}
}

type keySetProvider struct {
	set            jwk.Set
	requireKid     bool
	inferAlgorithm bool // true if a key without "alg" may use the message's algorithm
}

func (kp *keySetProvider) selectKey(sink KeySink, key jwk.Key, r Recipient, msg *Message) error {
	if uk, ok := key.(jwk.UnsupportedKey); ok {
		kid, _ := uk.KeyID()
		return fmt.Errorf(`key %q has unsupported key type %q and cannot be used for decryption; an extension module may be required to parse it: %w`, kid, uk.KeyType().String(), uk.Reason())
	}

	if usage, ok := key.KeyUsage(); ok {
		if usage != "" && usage != jwk.ForEncryption.String() {
			kid, _ := key.KeyID()
			return fmt.Errorf(`key %q has key_use=%q (expected %q for encryption)`, kid, usage, jwk.ForEncryption.String())
		}
	}

	if v, ok := key.Algorithm(); ok {
		kalg, ok := jwa.LookupKeyEncryptionAlgorithm(v.String())
		if !ok {
			return fmt.Errorf(`invalid key encryption algorithm %s`, v)
		}

		sink.Key(kalg, key)
		return nil
	}

	if !kp.inferAlgorithm {
		kid, _ := key.KeyID()
		return fmt.Errorf(`key %q in set has no "alg" field; set "alg" on the JWK to the algorithm you accept, use jwe.WithKey(alg, key), or pass jwe.WithInferAlgorithmFromKey(true) to jwe.WithKeySet`, kid)
	}

	// Decrypt supplies the resolved header as r.Headers() for key-set
	// selection, then checks the chosen algorithm again before use. The sender
	// chooses that value, so "dir" and PBES2 algorithms are not taken from it.
	for _, hdr := range []Headers{r.Headers(), msg.ProtectedHeaders()} {
		if hdr == nil {
			continue
		}
		v, ok := hdr.Algorithm()
		if !ok {
			continue
		}
		kalg, ok := jwa.LookupKeyEncryptionAlgorithm(v.String())
		if !ok {
			continue
		}
		if jwebb.IsDirect(kalg.String()) {
			kid, _ := key.KeyID()
			return fmt.Errorf(`key %q in set has no "alg" field, and jwe.WithKeySet does not take the algorithm %q from the message header; set "alg" on the JWK to the algorithm you accept, or use jwe.WithKey(alg, key)`, kid, kalg)
		}
		if jwebb.IsPBES2(kalg.String()) {
			// A PBES2 message makes the recipient run PBKDF2 with a
			// sender-chosen count, so only the JWK may select it.
			kid, _ := key.KeyID()
			return fmt.Errorf(`key %q in set has no "alg" field, and jwe.WithKeySet does not take the password-based algorithm %q from the message header; set "alg" on the JWK to the algorithm you accept, or use jwe.WithKey(alg, key)`, kid, kalg)
		}
		if !algorithmFitsKeyType(kalg.String(), key.KeyType()) {
			kid, _ := key.KeyID()
			return fmt.Errorf(`key %q in set has no "alg" field, and the algorithm %q from the message header does not fit its key type %q; set "alg" on the JWK, use jwe.WithKey(alg, key), or register the algorithm with jwe.RegisterAlgorithmForKeyType`, kid, kalg, key.KeyType())
		}
		sink.Key(kalg, key)
		return nil
	}

	kid, _ := key.KeyID()
	return fmt.Errorf(`key %q in set has no "alg" field and the JWE message has no recoverable "alg" header; declare "alg" on the JWK or use jwe.WithKey(alg, key) directly`, kid)
}

func (kp *keySetProvider) FetchKeys(_ context.Context, sink KeySink, r Recipient, msg *Message) error {
	if kp.requireKid {
		var key jwk.Key

		wantedKid, ok := r.Headers().KeyID()
		if !ok || wantedKid == "" {
			return fmt.Errorf(`failed to find matching key: no key ID ("kid") specified in token but multiple keys available in key set`)
		}
		// Otherwise we better be able to look up the key, baby.
		v, ok := kp.set.LookupKeyID(wantedKid)
		if !ok {
			return fmt.Errorf(`failed to find key with key ID %q in key set`, wantedKid)
		}
		key = v

		return kp.selectKey(sink, key, r, msg)
	}

	// Collect per-key errors and surface them via errors.Join when
	// nothing produced a usable (alg, key) pair. Without this, a
	// caller debugging "why didn't my keyset match" got no signal —
	// the descriptive error in selectKey ("key %q in set has no
	// 'alg' field...") was constructed but silently swallowed.
	var perKeyErrs []error
	var emitted bool
	for i := range kp.set.Len() {
		key, ok := kp.set.Key(i)
		if !ok {
			break // The set shrank after Len; retain candidates already emitted.
		}
		err := kp.selectKey(sink, key, r, msg)
		if err != nil {
			perKeyErrs = append(perKeyErrs, err)
			continue
		}
		emitted = true
	}
	if !emitted && len(perKeyErrs) > 0 {
		return fmt.Errorf(`failed to select any usable key from set of %d (no key produced a usable (alg, key) pair): %w`, kp.set.Len(), errors.Join(perKeyErrs...))
	}
	return nil
}

// KeyProviderFunc is a type of KeyProvider that is implemented by
// a single function. You can use this to create ad-hoc `KeyProvider`
// instances.
type KeyProviderFunc func(context.Context, KeySink, Recipient, *Message) error

func (kp KeyProviderFunc) FetchKeys(ctx context.Context, sink KeySink, r Recipient, msg *Message) error {
	return kp(ctx, sink, r, msg)
}
