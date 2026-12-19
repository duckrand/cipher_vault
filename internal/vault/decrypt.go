package vault

import (
	"encoding/hex"
	"errors"

	"cipher_vault/internal/crypto"
	"cipher_vault/internal/format"
)

// 使用固定参数和头部中的盐派生密钥, 认证成功后返回原始字节
func Decrypt(data, password []byte) ([]byte, error) {
	h, err := format.Parse(data)
	if err != nil {
		return nil, err
	}
	key, err := crypto.DeriveKey(password, h.Salt)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	// 认证时直接使用输入的原始头部, 避免重新序列化改变 AAD
	encoded, err := crypto.Open(key, h.Nonce, data[format.HeaderSize:], data[:format.HeaderSize])
	if err != nil {
		return nil, err
	}
	// 仅在认证成功后解释类型字节, 原始内容直接交给调用方清理
	if encoded[0] == raw {
		return encoded[1:], nil
	}
	defer clear(encoded)
	return unpackHex(encoded)
}

// 严格检查类型、长度和分组信息, 再按字符位置恢复大小写和分隔符
func unpackHex(encoded []byte) ([]byte, error) {
	invalid := errors.New("密文载荷编码无效")
	if len(encoded) < 1+packedSize {
		return nil, invalid
	}
	kind := encoded[0] &^ grouped
	if kind < hexLower || kind > hexMixed {
		return nil, invalid
	}
	meta := encoded[1+packedSize:]
	width := digits
	var sep byte
	if encoded[0]&grouped != 0 {
		if len(meta) < 2 {
			return nil, invalid
		}
		width, sep = int(meta[len(meta)-2]), meta[len(meta)-1]
		if width == 0 || width >= digits || digits%width != 0 || (sep != '-' && sep != ' ') {
			return nil, invalid
		}
		meta = meta[:len(meta)-2]
	}
	if (kind == hexMixed && len(meta) != maskSize) || (kind != hexMixed && len(meta) != 0) {
		return nil, invalid
	}
	var text [digits]byte
	defer clear(text[:])
	hex.Encode(text[:], encoded[1:1+packedSize])
	for i, c := range text {
		upper := kind == hexMixed && meta[i/8]&(1<<uint(i%8)) != 0
		if upper && c < 'a' {
			return nil, invalid
		}
		if c >= 'a' && (kind == hexUpper || upper) {
			text[i] -= 'a' - 'A'
		}
	}
	out := make([]byte, 0, digits+digits/width-1)
	for i, c := range text {
		if i > 0 && i%width == 0 {
			out = append(out, sep)
		}
		out = append(out, c)
	}
	return out, nil
}
