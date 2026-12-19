package crypto

import (
	"errors"

	"golang.org/x/crypto/argon2"
)

// 使用 Argon2id 从密码和盐派生 32 字节密钥
func DeriveKey(password []byte, salt [SaltSize]byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("密码不能为空")
	}
	// 派生成本由版本固定, 不从未认证的密文读取
	return argon2.IDKey(password, salt[:], Iterations, MemoryKiB, Parallelism, KeySize), nil
}
