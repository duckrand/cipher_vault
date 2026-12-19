package crypto

import (
	"encoding/hex"
	"testing"
)

// 用独立向量核对派生密钥, 并拒绝空主密码
func TestDeriveKey(t *testing.T) {
	var salt [SaltSize]byte
	for i := range salt {
		salt[i] = byte(i)
	}
	k, err := DeriveKey([]byte(" demo CV3 "), salt)
	defer clear(k)
	if err != nil || hex.EncodeToString(k) != "1c1233f36d80e28cbd7d0fb7621600e00e59411e6294d0c66cd81c827550d4f0" {
		t.Fatal("派生密钥与独立向量不一致", err)
	}
	if _, err := DeriveKey(nil, salt); err == nil {
		t.Fatal("接受空密码")
	}
}
