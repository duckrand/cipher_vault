package format

import "cipher_vault/internal/crypto"

// 公开头部中的随机字段, 协议标识和版本由常量确定
type Header struct {
	Salt  [crypto.SaltSize]byte  // Argon2id 随机盐, 16 字节
	Nonce [crypto.NonceSize]byte // GCM 随机数, 12 字节
}

// 按固定偏移写入协议标识、版本和随机字段, 返回完整 AAD
func (h Header) Marshal() []byte {
	b := make([]byte, HeaderSize)
	copy(b, Magic)
	b[len(Magic)] = Version
	copy(b[saltOffset:nonceOffset], h.Salt[:])
	copy(b[nonceOffset:], h.Nonce[:])
	return b
}
