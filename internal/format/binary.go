package format

import (
	"bytes"
	"errors"
)

// 校验公开头部和容器大小, 范围内的长度变化由 GCM 认证检测
func Parse(b []byte) (Header, error) {
	var h Header
	if len(b) < MinBinary || len(b) > MaxBinary || string(b[:len(Magic)]) != Magic {
		return h, errors.New("CV2 魔数或容器长度错误")
	}
	if b[len(Magic)] != Version {
		return h, errors.New("不支持的密文版本")
	}
	copy(h.Salt[:], b[saltOffset:nonceOffset])
	copy(h.Nonce[:], b[nonceOffset:HeaderSize])
	return h, nil
}

// 按指定或自动识别的格式解析密文, 返回容器和编码名称
func Decode(data []byte, mode string) ([]byte, string, error) {
	// 二进制以 CV 开头, 其 Base32 编码以 I 开头, 解析失败不回退
	if mode == Auto {
		if bytes.HasPrefix(data, []byte(Magic)) {
			mode = Binary
		} else {
			mode = Base32
		}
	}
	switch mode {
	case Binary:
	case Base32:
		var err error
		data, err = decodeText(data)
		if err != nil {
			return nil, "", err
		}
	default:
		return nil, "", errors.New("不支持的密文格式")
	}
	// 两种表示共用内部容器校验, 通过校验的头部仍需 GCM 认证
	if _, err := Parse(data); err != nil {
		return nil, "", err
	}
	return data, mode, nil
}
