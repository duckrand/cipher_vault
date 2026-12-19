package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// 仅认证失败时允许重新输入主密码
var ErrAuthentication = errors.New("密码错误或密文损坏")

// 使用 32 字节密钥初始化 AES-256-GCM
func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("AES 密钥长度无效")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// 以头部为附加认证数据, 返回密文和末尾的认证标签
func Seal(key []byte, nonce [NonceSize]byte, plain, header []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nonce[:], plain, header), nil
}

// 验证头部和载荷的完整性, 成功后返回明文
func Open(key []byte, nonce [NonceSize]byte, payload, header []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	// 认证失败无法区分口令错误和密文篡改, 统一报错且不返回任何明文
	plain, err := a.Open(nil, nonce[:], payload, header)
	if err != nil {
		return nil, ErrAuthentication
	}
	return plain, nil
}
