package format

import (
	"encoding/base32"
	"errors"
)

// 将二进制容器编码为可按五字符分组的 Base32 文本
func Encode(b []byte, grouped bool) []byte {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	n := enc.EncodedLen(len(b))
	size := n
	if grouped {
		size += (n - 1) / groupSize
	}
	out := make([]byte, size)
	// 从后向前插入分隔符, 避免再分配一份完整文本
	enc.Encode(out[:n], b)
	if !grouped {
		return out
	}
	for i := n - 1; i >= 0; i-- {
		j := i + i/groupSize
		out[j] = out[i]
		if i > 0 && i%groupSize == 0 {
			out[j-1] = '-'
		}
	}
	return out
}

// 还原无填充的 Base32 正文, 容器校验由调用方负责
func decodeText(b []byte) ([]byte, error) {
	invalid := errors.New("Base32 格式错误")
	// 先限制含分隔符的总长度, 再限制有效符号数, 避免大量空白绕过输入上限
	if len(b) == 0 || len(b) > MaxText || (b[0] != 'I' && b[0] != 'i') {
		return nil, invalid
	}
	symbols := make([]byte, 0, min(len(b), maxSymbols))
	for _, c := range b {
		switch c {
		case ' ', '\r', '\n', '\t', '-':
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if len(symbols) == maxSymbols || !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return nil, invalid
		}
		symbols = append(symbols, c)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	n := enc.DecodedLen(len(symbols))
	// 无填充编码的末组只能对应整数个字节, 反算符号数可排除非法末组长度
	if n == 0 || enc.EncodedLen(n) != len(symbols) {
		return nil, invalid
	}
	out := make([]byte, n)
	count, err := enc.Decode(out, symbols)
	if err != nil || count != n {
		return nil, invalid
	}
	// 末组未使用的低位必须为零, 重编码比对可拒绝解码结果相同的非规范写法
	tail := n % 5
	if tail != 0 && enc.EncodeToString(out[n-tail:]) != string(symbols[len(symbols)-enc.EncodedLen(tail):]) {
		return nil, invalid
	}
	return out, nil
}
