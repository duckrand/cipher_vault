package vault

import (
	"cipher_vault/internal/crypto"
	"cipher_vault/internal/format"
)

// 每次加密独立生成随机盐和 GCM 随机数
func newHeader() (format.Header, error) {
	var h format.Header
	if err := crypto.Random(h.Salt[:]); err != nil {
		return h, err
	}
	if err := crypto.Random(h.Nonce[:]); err != nil {
		return h, err
	}
	return h, nil
}
