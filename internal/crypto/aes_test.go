package crypto

import (
	"bytes"
	"testing"
)

// 检查加解密往返、头部篡改和错误密钥长度
func TestGCM(t *testing.T) {
	key := make([]byte, KeySize)
	var nonce [NonceSize]byte
	aad := []byte("header")
	plain := []byte{0, 255}
	payload, err := Seal(key, nonce, plain, aad)
	if err != nil || len(payload) != len(plain)+TagSize {
		t.Fatal(err)
	}
	got, err := Open(key, nonce, payload, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal(err)
	}
	aad[0] ^= 1
	if got, err := Open(key, nonce, payload, aad); err == nil || got != nil {
		t.Fatal("接受错误 AAD")
	}
	if _, err := Seal(key[:16], nonce, nil, nil); err == nil {
		t.Fatal("接受短密钥")
	}
}
