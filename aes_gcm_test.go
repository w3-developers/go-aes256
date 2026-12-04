package aes256

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

const (
	testKey1 = "c15c8b321d3fc4bfe309c558664477dfc0b42a757d008bb2a87815849c84ab03"
	testKey2 = "44a5f271859a00406b36b94914ca8284a394060164b1418bb463af51c344da39"
)

func stringKeyToBytes(t *testing.T, sKey string) []byte {
	t.Helper()

	key, err := hex.DecodeString(sKey)
	if err != nil {
		t.Fatalf("DecodeString() error = %v", err)
	}

	return key
}

func newTestCipher(t *testing.T, sKey string) *AES256GCM {
	t.Helper()

	c, err := NewAES256GCM(stringKeyToBytes(t, sKey))
	if err != nil {
		t.Fatalf("NewAES256GCM() error = %v", err)
	}

	return c
}

func TestNewAES256GCM_InvalidKeySize(t *testing.T) {
	for _, size := range []int{0, 16, 24, 31, 33, 64} {
		_, err := NewAES256GCM(make([]byte, size))
		if !errors.Is(err, ErrInvalidKeySize) {
			t.Errorf("NewAES256GCM(len=%d) error = %v, want %v", size, err, ErrInvalidKeySize)
		}
	}
}

func TestNewAES256GCM_KeyNotRetained(t *testing.T) {
	key := stringKeyToBytes(t, testKey1)

	aes256, err := NewAES256GCM(key)
	if err != nil {
		t.Fatalf("NewAES256GCM() error = %v", err)
	}

	encrypted, err := aes256.Encrypt([]byte("hello"))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	for i := range key {
		key[i] = 0
	}

	if _, err := aes256.Decrypt(encrypted); err != nil {
		t.Fatalf("Decrypt() after key wipe error = %v", err)
	}
}

func TestAES256GCM_EncryptDecrypt(t *testing.T) {
	aes256 := newTestCipher(t, testKey1)

	plaintext := []byte("hello world")

	encrypted, err := aes256.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	if want := 12 + len(plaintext) + 16; len(encrypted) != want {
		t.Fatalf("len(Encrypt()) = %d, want %d", len(encrypted), want)
	}

	decrypted, err := aes256.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("Decrypt() = %q, want %q", decrypted, plaintext)
	}
}

func TestAES256GCM_Encrypt_UsesRandomNonce(t *testing.T) {
	aes256 := newTestCipher(t, testKey1)

	plaintext := []byte("same plaintext")

	encrypted1, err := aes256.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("first Encrypt() error = %v", err)
	}

	encrypted2, err := aes256.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("second Encrypt() error = %v", err)
	}

	if bytes.Equal(encrypted1, encrypted2) {
		t.Fatal("expected different ciphertexts for same plaintext")
	}
}

func TestAES256GCM_Decrypt_TooShort(t *testing.T) {
	aes256 := newTestCipher(t, testKey1)

	tests := []struct {
		name string
		data []byte
	}{
		{name: "nil", data: nil},
		{name: "empty", data: []byte{}},
		{name: "shorter than nonce", data: []byte{1, 2, 3}},
		{name: "nonce only", data: make([]byte, 12)},
		{name: "nonce plus partial tag", data: make([]byte, 12+15)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := aes256.Decrypt(tt.data)
			if !errors.Is(err, ErrCiphertextTooShort) {
				t.Fatalf("Decrypt() error = %v, want %v", err, ErrCiphertextTooShort)
			}
		})
	}
}

func TestAES256GCM_Decrypt_TamperedCiphertext(t *testing.T) {
	aes256 := newTestCipher(t, testKey1)

	encrypted, err := aes256.Encrypt([]byte("sensitive data"))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	encrypted[len(encrypted)-1] ^= 0xff

	if _, err := aes256.Decrypt(encrypted); err == nil {
		t.Fatal("expected authentication error, got nil")
	}
}

func TestAES256GCM_Decrypt_WithDifferentKey(t *testing.T) {
	aes1 := newTestCipher(t, testKey1)
	aes2 := newTestCipher(t, testKey2)

	encrypted, err := aes1.Encrypt([]byte("hello"))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	if _, err := aes2.Decrypt(encrypted); err == nil {
		t.Fatal("expected error when decrypting with different key")
	}
}

func TestAES256GCM_Encrypt_EmptyPlaintext(t *testing.T) {
	aes256 := newTestCipher(t, testKey1)

	encrypted, err := aes256.Encrypt(nil)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	decrypted, err := aes256.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}

	if len(decrypted) != 0 {
		t.Fatalf("Decrypt() len = %d, want 0", len(decrypted))
	}
}

func TestAES256GCM_AAD_RoundTrip(t *testing.T) {
	aes256 := newTestCipher(t, testKey1)

	plaintext := []byte("card number")
	aad := []byte("users:card:42")

	encrypted, err := aes256.EncryptWithAAD(plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptWithAAD() error = %v", err)
	}

	decrypted, err := aes256.DecryptWithAAD(encrypted, aad)
	if err != nil {
		t.Fatalf("DecryptWithAAD() error = %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("DecryptWithAAD() = %q, want %q", decrypted, plaintext)
	}
}

func TestAES256GCM_AAD_Mismatch(t *testing.T) {
	aes256 := newTestCipher(t, testKey1)

	encrypted, err := aes256.EncryptWithAAD([]byte("card number"), []byte("users:card:42"))
	if err != nil {
		t.Fatalf("EncryptWithAAD() error = %v", err)
	}

	if _, err := aes256.DecryptWithAAD(encrypted, []byte("users:card:43")); err == nil {
		t.Fatal("expected error for wrong AAD, got nil")
	}

	if _, err := aes256.Decrypt(encrypted); err == nil {
		t.Fatal("expected error when decrypting without AAD, got nil")
	}
}

func TestAES256GCM_NilAADMatchesPlainMethods(t *testing.T) {
	aes256 := newTestCipher(t, testKey1)

	plaintext := []byte("hello")

	encrypted, err := aes256.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	decrypted, err := aes256.DecryptWithAAD(encrypted, nil)
	if err != nil {
		t.Fatalf("DecryptWithAAD(nil) error = %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("DecryptWithAAD(nil) = %q, want %q", decrypted, plaintext)
	}
}
