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
	pwd := []byte(" demo CV3 ")
	plain, err := Decrypt(b, pwd)
	if err != nil || string(plain) != "测试\nCV3" {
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
	compact, _, err := format.Decode([]byte("INLAGIBBEIRSIJJGE4UCSKRLFQWS4LZQGEZDGNBVGY3TQOJ2HOMZUY4JNSJRRFGMWEZ4ZFEQMDD2GL4EWJCM4NPJZOA2KFWQXC5G7OQ7R7JMPVYVWPWVJHFA"), format.Auto)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Decrypt(compact, pwd)
	if err != nil || string(restored) != "00Af-00Af-00Af-00Af-00Af-00Af-00Af-00Af-00Af-00Af" {
		t.Fatal("紧凑向量还原失败", err)
	}
	// 使用 Python zlib 和 AESGCM 生成的独立向量验证无封装的 DEFLATE 流
	compressed, _, err := format.Decode([]byte("INLAGQCBIJBUIRKGI5EESSSLJRGU4T2QKFJFGVCVKZLVQWK2LMKDIGFMT4RHESUUBK66SGWRI7ZG3ZDZ4U63KKFB53B24DT36E4EXRQ"), format.Auto)
	if err != nil {
		t.Fatal(err)
	}
	restored, err = Decrypt(compressed, pwd)
	if err != nil || string(restored) != strings.Repeat("backup\n", 100) {
		t.Fatal("压缩向量还原失败", err)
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
		{"00af81bc0bde79c25567ab514af7bd3d690812fe", 68, 130, 109},
		{"00AF81BC0BDE79C25567AB514AF7BD3D690812FE", 68, 130, 109},
		{"00Af81bC0bde79c25567ab514af7bd3d690812fe", 73, 140, 117},
		{"00af-81bc-0bde-79c2-5567-ab51-4af7-bd3d-6908-12fe", 70, 134, 112},
		{"00Af 81bC 0bde 79c2 5567 ab51 4af7 bd3d 6908 12fe", 75, 143, 120},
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
		append([]byte{5}, body...),
		append([]byte{hexMixed}, body...),
		append(append([]byte{hexMixed}, body...), 1, 0, 0, 0, 0),
		append(append([]byte{grouped | hexUpper}, body...), 0, '-'),
		append(append([]byte{grouped | hexLower}, body...), 4, '_'),
	} {
		if _, err := unpack(bad); err == nil {
			t.Fatal(bad)
		}
	}
}

// 重复十六进制也可能更适合压缩, 短文本不应因压缩变长
func TestChooseEncoding(t *testing.T) {
	for plain, want := range map[string]byte{
		"abc": raw,
		"00af81bc0bde79c25567ab514af7bd3d690812fe": hexLower,
		strings.Repeat("0", digits):                deflated,
		strings.Repeat("账号: example\n", 50):        deflated,
	} {
		encoded, err := pack([]byte(plain))
		if err != nil || encoded[0] != want || len(encoded) > len(plain)+1 {
			t.Fatal(plain, err)
		}
		restored, err := unpack(encoded)
		if err != nil || string(restored) != plain {
			t.Fatal("载荷还原失败", err)
		}
	}
}

// 截断、尾随字节或拼接第二个流都不能返回部分明文
func TestInvalidDeflate(t *testing.T) {
	encoded, err := pack(bytes.Repeat([]byte("demo"), 100))
	if err != nil || encoded[0] != deflated {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		{deflated}, {deflated, 0xff}, bytes.Clone(encoded[:len(encoded)-1]),
		append(bytes.Clone(encoded), 0), append(bytes.Clone(encoded), encoded[1:]...),
	} {
		if plain, err := unpack(bad); err == nil || plain != nil {
			t.Fatal("接受损坏的压缩流")
		}
	}
}

// 即使压缩载荷很小也必须拒绝超出原文上限的结果
func TestInflateLimit(t *testing.T) {
	encoded, err := pack(make([]byte, format.MaxPlain+1))
	if err != nil || encoded[0] != deflated {
		t.Fatal(err)
	}
	if plain, err := unpack(encoded); err == nil || plain != nil {
		t.Fatal("接受超限压缩数据")
	}
}

// 任意输入经编码再还原必须逐字节一致, 不执行密钥派生
func FuzzPack(f *testing.F) {
	for _, seed := range []string{strings.Repeat("00Af", 10), strings.Repeat("ab-", 19) + "ab", strings.Repeat("aB ", 19) + "aB", strings.Repeat("00af-", 8) + "00af 00af", "\x00\xff", ""} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, plain []byte) {
		_, _ = unpackHex(plain)
		encoded, err := pack(plain)
		if err != nil {
			t.Fatal(err)
		}
		got, err := unpack(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(plain, got) {
			t.Fatal("还原结果不同")
		}
	})
}
