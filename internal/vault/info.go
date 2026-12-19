package vault

import (
	"fmt"

	"cipher_vault/internal/crypto"
	"cipher_vault/internal/format"
)

// 展示无需密码即可读取的公开字段, 并标明认证状态
func Info(data []byte, encoding string) (string, error) {
	h, err := format.Parse(data)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("未认证，不代表密码正确或数据完整\n版本 CV%d\n编码 %s\n加密算法 AES-256-GCM\n派生算法 Argon2id v0x13\n内存 %d KiB\n迭代次数 %d\n并行度 %d\n盐长度 %d 字节\nNonce 长度 %d 字节\n密文长度（含标签） %d 字节\n", format.Version, encoding, crypto.MemoryKiB, crypto.Iterations, crypto.Parallelism, len(h.Salt), len(h.Nonce), len(data)-format.HeaderSize), nil
}
