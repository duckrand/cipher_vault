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
	k, err := DeriveKey([]byte(" demo CV2 "), salt)
	defer clear(k)
	if err != nil || hex.EncodeToString(k) != "f7ae1f4e81d5e02e2ad6b05975baddc15792a348105fa0ec31dcd90580cf188a" {
		t.Fatal("派生密钥与独立向量不一致", err)
	}
	if _, err := DeriveKey(nil, salt); err == nil {
		t.Fatal("接受空密码")
	}
}
