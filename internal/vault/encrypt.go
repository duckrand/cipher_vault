package vault

import (
	"bytes"
	"encoding/hex"
	"errors"

	"cipher_vault/internal/crypto"
	"cipher_vault/internal/format"
)

// 使用新生成的盐和随机数将明文封装为 CV2 二进制容器
func Encrypt(plain, password []byte) ([]byte, error) {
	if len(plain) > format.MaxPlain {
		return nil, errors.New("明文超过 100 MiB")
	}
	h, err := newHeader()
	if err != nil {
		return nil, err
	}
	key, err := crypto.DeriveKey(password, h.Salt)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	// 以最终写入容器的完整头部作为 AAD, 让认证标签同时保护公开字段和载荷
	header := h.Marshal()
	encoded := pack(plain)
	defer clear(encoded)
	payload, err := crypto.Seal(key, h.Nonce, encoded, header)
	if err != nil {
		return nil, err
	}
	return append(header, payload...), nil
}

// 仅对能逐字节还原的十六进制文本启用紧凑编码, 其他内容原样保存
func pack(plain []byte) []byte {
	if len(plain) >= digits && len(plain) < 2*digits {
		if encoded := packHex(plain); encoded != nil {
			return encoded
		}
	}
	out := make([]byte, 1+len(plain))
	out[0] = raw
	copy(out[1:], plain)
	return out
}

// 识别固定组宽的十六进制文本, 将分组信息和大小写标记一同加密
func packHex(plain []byte) []byte {
	var text [digits]byte
	defer clear(text[:])
	var mask [maskSize]byte
	defer clear(mask[:])
	width := digits
	var sep byte
	if len(plain) > digits {
		width = bytes.IndexAny(plain, "- ")
		if width <= 0 || width >= digits || digits%width != 0 || len(plain) != digits+digits/width-1 {
			return nil
		}
		sep = plain[width]
	}
	var kind byte
	for i := range text {
		pos := i + i/width
		// 每个分隔位置都必须与首组一致, 防止丢失空格或混合分隔符
		if i > 0 && i%width == 0 && plain[pos-1] != sep {
			return nil
		}
		c := plain[pos]
		text[i] = c
		switch {
		case c >= 'A' && c <= 'F':
			kind |= hexUpper
			mask[i/8] |= 1 << uint(i%8)
		case c >= 'a' && c <= 'f':
			kind |= hexLower
		case c < '0' || c > '9':
			return nil
		}
	}
	if kind == 0 {
		kind = hexLower
	}
	out := make([]byte, 1+packedSize, 1+packedSize+maskSize+2)
	out[0] = kind
	if _, err := hex.Decode(out[1:], text[:]); err != nil {
		clear(out)
		return nil
	}
	if kind == hexMixed {
		out = append(out, mask[:]...)
	}
	if sep != 0 {
		out[0] |= grouped
		out = append(out, byte(width), sep)
	}
	return out
}
