package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

type Key [32]byte

type Signature [ed25519.SignatureSize]byte

var keyEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func (k Key) String() string { return keyEncoding.EncodeToString(k[:]) }

func (k Key) Hex() string { return hex.EncodeToString(k[:]) }

func (k Key) Short() string { return k.String()[:8] }

func (k Key) IsZero() bool { return k == Key{} }

func (k Key) Less(other Key) bool { return bytes.Compare(k[:], other[:]) < 0 }

func (k Key) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

func (k *Key) UnmarshalText(text []byte) error {
	parsed, err := ParseKey(string(text))
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}

func ParseKey(s string) (Key, error) {
	var k Key
	raw, err := keyEncoding.DecodeString(strings.ToLower(strings.TrimSpace(s)))
	if err != nil || len(raw) != len(k) {
		return k, errors.New("not a marmot key")
	}
	copy(k[:], raw)
	return k, nil
}

func NewPrivateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k, nil
}

func (k Key) Public() Key {
	var pub Key
	out, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	copy(pub[:], out)
	return pub
}

func NewSigningSeed() (Key, error) {
	var k Key
	_, err := rand.Read(k[:])
	return k, err
}

func (k Key) SigningPublic() Key {
	var pub Key
	copy(pub[:], ed25519.NewKeyFromSeed(k[:]).Public().(ed25519.PublicKey))
	return pub
}

func sign(seed Key, context string, message []byte) Signature {
	var sig Signature
	copy(sig[:], ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), append([]byte(context), message...)))
	return sig
}

func verify(public Key, context string, message []byte, sig Signature) bool {
	return ed25519.Verify(public[:], append([]byte(context), message...), sig[:])
}

func keyed(key Key, label string, parts ...[]byte) Key {
	h, err := blake2s.New256(key[:])
	if err != nil {
		panic(err)
	}
	h.Write([]byte(label))
	for _, part := range parts {
		h.Write(part)
	}
	var out Key
	h.Sum(out[:0])
	return out
}

func CleanName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ' || r == '.':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > MaxName {
		out = strings.TrimRight(out[:MaxName], "-")
	}
	return out
}

var reservedNames = map[string]bool{"localhost": true, "broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true, "marmot": true}

func UsableName(name string) bool {
	return name != "" && name == CleanName(name) && !reservedNames[name]
}
