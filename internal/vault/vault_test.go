package vault

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"cipher_vault/internal/crypto"
	"cipher_vault/internal/format"
)

// 验证不同内容在两种编码下均可恢复, 并检查盐和随机数是否重复
func TestRoundTrip(t *testing.T) {
	pwd := []byte("演示口令")
	for _, plain := range [][]byte{nil, []byte("中文\n第二行\n"), []byte("%PDF-1.7\x00\xff\xfe")} {
		b, err := Encrypt(plain, pwd)
		if err != nil {
			t.Fatal(err)
		}
		for _, data := range [][]byte{b, format.Encode(b, true)} {
			raw, _, err := format.Decode(data, format.Auto)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decrypt(raw, pwd)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatal(err)
			}
		}
	}
	a, err := newHeader()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newHeader()
	if err != nil || a.Salt == b.Salt || a.Nonce == b.Nonce {
		t.Fatal("随机值重复", err)
	}
}

// 核对独立向量的恢复结果及错误密码和篡改时的行为
func TestIndependentVector(t *testing.T) {
	txt, err := os.ReadFile("../../tests/testdata/vector.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, mode, err := format.Decode(txt, format.Auto)
	if err != nil {
		t.Fatal(err)
	}
	pwd := []byte(" demo CV2 ")
	plain, err := Decrypt(b, pwd)
	if err != nil || string(plain) != "测试\nCV2" {
		t.Fatal(err)
	}
	info, err := Info(b, mode)
	if err != nil || strings.Contains(info, "测试") || !strings.Contains(info, "未认证") {
		t.Fatal(info, err)
	}
	if err = Verify(b, pwd); err != nil {
		t.Fatal(err)
	}
	// 独立实现生成的紧凑载荷同时包含前导零、混合大小写和分隔符
	compact, _, err := format.Decode([]byte("INLAEIBBEIRSIJJGE4UCSKRLFQWS4LZQGEZDGNBVGY3TQOJ2HPFASMY4XRNLTTU37P6MOWRTVYFGYOUFNV6S3VN6PYEBSUS3S6NQMURK7QOW4UKQB63J2VEO"), format.Auto)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Decrypt(compact, pwd)
	if err != nil || string(restored) != "00Af-00Af-00Af-00Af-00Af-00Af-00Af-00Af-00Af-00Af" {
		t.Fatal("紧凑向量还原失败", err)
	}
	for _, idx := range []int{-1, 3, 19, format.HeaderSize, format.HeaderSize + 1, len(b) - 1} {
		bad := bytes.Clone(b)
		password := pwd
		if idx < 0 {
			password = bytes.TrimSpace(pwd)
		} else {
			bad[idx] ^= 1
		}
		got, err := Decrypt(bad, password)
		if got != nil || err != crypto.ErrAuthentication {
			t.Fatal(idx, err)
		}
	}
	for _, bad := range [][]byte{b[:len(b)-1], append(b, 0)} {
		if got, err := Decrypt(bad, pwd); got != nil || err != crypto.ErrAuthentication {
			t.Fatal("接受截断或尾随数据", err)
		}
	}
}

// 记录虚构样例及其预期的容器和文本长度
type lengthCase struct {
	plain   string // 原始内容, 例如带前导零的十六进制文本
	binary  int    // 二进制容器字节数, 例如 68
	grouped int    // 默认分组字符数
	compact int    // 无分组字符数
}

// 对照原始字节和两种文本长度, 验证紧凑编码与无损回退
func TestCompactLengths(t *testing.T) {
	pwd := []byte("example")
	for _, tc := range []lengthCase{
		{strings.Repeat("0", 40), 68, 130, 109},
		{strings.Repeat("00af", 10), 68, 130, 109},
		{strings.Repeat("00AF", 10), 68, 130, 109},
		{strings.Repeat("00Af", 10), 73, 140, 117},
		{strings.Repeat("00af-", 9) + "00af", 70, 134, 112},
		{strings.Repeat("00Af ", 9) + "00Af", 75, 143, 120},
		{strings.Repeat("g", 40), 88, 169, 141},
		{"中文\n第二行\n", 65, 124, 104},
		{"", 48, 92, 77},
	} {
		plain := tc.plain
		b, err := Encrypt([]byte(plain), pwd)
		if err != nil {
			t.Fatal(err)
		}
		groupedText, compact := format.Encode(b, true), format.Encode(b, false)
		t.Logf("%q: 原文 %d 字节, 容器 %d 字节, 分组 %d 字符, 无分组 %d 字符", plain, len(plain), len(b), len(groupedText), len(compact))
		if len(b) != tc.binary || len(groupedText) != tc.grouped || len(compact) != tc.compact {
			t.Fatal("密文长度不符")
		}
		for _, text := range [][]byte{groupedText, compact} {
			decoded, _, err := format.Decode(text, format.Auto)
			if err != nil || !bytes.Equal(decoded, b) {
				t.Fatal(err)
			}
		}
		got, err := Decrypt(b, pwd)
		if err != nil || string(got) != plain {
			t.Fatal("还原失败", err)
		}
	}
}

// 拒绝未知类型、非法位图和分组参数
func TestInvalidEncoding(t *testing.T) {
	body := make([]byte, packedSize)
	for _, bad := range [][]byte{
		nil, {hexLower},
		append([]byte{4}, body...),
		append([]byte{hexMixed}, body...),
		append(append([]byte{hexMixed}, body...), 1, 0, 0, 0, 0),
		append(append([]byte{grouped | hexUpper}, body...), 0, '-'),
		append(append([]byte{grouped | hexLower}, body...), 4, '_'),
	} {
		if _, err := unpackHex(bad); err == nil {
			t.Fatal(bad)
		}
	}
}

// 任意输入经编码再还原必须逐字节一致, 不执行密钥派生
func FuzzPack(f *testing.F) {
	for _, seed := range []string{strings.Repeat("00Af", 10), strings.Repeat("ab-", 19) + "ab", strings.Repeat("aB ", 19) + "aB", strings.Repeat("00af-", 8) + "00af 00af", "\x00\xff", ""} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, plain []byte) {
		_, _ = unpackHex(plain)
		encoded := pack(plain)
		got := encoded[1:]
		if encoded[0] != raw {
			var err error
			got, err = unpackHex(encoded)
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(plain, got) {
			t.Fatal("还原结果不同")
		}
	})
}
