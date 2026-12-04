package aes256

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

const KeySize = 32

var (
	ErrInvalidKeySize     = errors.New("aes256: key must be 32 bytes")
	ErrCiphertextTooShort = errors.New("aes256: ciphertext too short")
)

type AES256GCM struct {
	aead cipher.AEAD
}

func NewAES256GCM(key []byte) (*AES256GCM, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKeySize
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return &AES256GCM{aead: aead}, nil
}

func (a *AES256GCM) Encrypt(plaintext []byte) ([]byte, error) {
	return a.EncryptWithAAD(plaintext, nil)
}

func (a *AES256GCM) Decrypt(data []byte) ([]byte, error) {
	return a.DecryptWithAAD(data, nil)
}

func (a *AES256GCM) EncryptWithAAD(plaintext, aad []byte) ([]byte, error) {
	nonceSize := a.aead.NonceSize()
	out := make([]byte, nonceSize, nonceSize+len(plaintext)+a.aead.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}

	return a.aead.Seal(out, out, plaintext, aad), nil
}

func (a *AES256GCM) DecryptWithAAD(data, aad []byte) ([]byte, error) {
	nonceSize := a.aead.NonceSize()
	if len(data) < nonceSize+a.aead.Overhead() {
		return nil, ErrCiphertextTooShort
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]

	return a.aead.Open(nil, nonce, ciphertext, aad)
}
