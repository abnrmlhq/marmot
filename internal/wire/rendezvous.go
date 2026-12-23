package wire

import (
	"crypto/rand"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	rendezvousContext  = "marmot rendezvous"
	RendezvousOverhead = chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
)

func (n Network) RendezvousSalt(device Key) []byte {
	salt := n.derive("marmot rendezvous salt", device[:])
	return salt[:16]
}

func (n Network) rendezvousCipher(device Key) interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
} {
	key := n.derive("marmot rendezvous seal", device[:])
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		panic(err)
	}
	return aead
}

func (n Network) SealRendezvous(rec Record) ([]byte, error) {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return n.rendezvousCipher(rec.Key).Seal(nonce, nonce, rec.Append(nil), []byte(rendezvousContext)), nil
}

func (n Network) OpenRendezvous(device Key, sealed []byte) (Record, bool) {
	if len(sealed) < RendezvousOverhead {
		return Record{}, false
	}
	nonce, body := sealed[:chacha20poly1305.NonceSizeX], sealed[chacha20poly1305.NonceSizeX:]
	plain, err := n.rendezvousCipher(device).Open(nil, nonce, body, []byte(rendezvousContext))
	if err != nil {
		return Record{}, false
	}
	rec, err := ParseRecord(plain)
	if err != nil || rec.Key != device || !rec.Valid(n.Root) {
		return Record{}, false
	}
	return rec, true
}
