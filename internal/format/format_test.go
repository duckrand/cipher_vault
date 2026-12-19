package format

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"rsc.io/qr"
)

// 还原公开测试向量中的二进制容器
func vector(t testing.TB) []byte {
	t.Helper()
	b, err := hex.DecodeString("435603000102030405060708090a0b0c0d0e0f101112131415161718191a1bf0cdbb417315e1c3b03663624c38b11d433f5f1dc2808f40891f6e")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// 检查固定头部、协议标识、版本和容器最小长度
func TestParse(t *testing.T) {
	b := vector(t)
	h, err := Parse(b)
	if err != nil || !bytes.Equal(h.Marshal(), b[:HeaderSize]) {
		t.Fatal(err)
	}
	for _, i := range []int{0, 1, 2} {
		bad := bytes.Clone(b)
		bad[i] = 255
		for _, data := range [][]byte{bad, Encode(bad, true)} {
			if _, _, err := Decode(data, Auto); err == nil {
				t.Fatalf("接受偏移 %d 的非法值", i)
			}
		}
	}
	previous := bytes.Clone(b)
	previous[2] = 2
	for _, old := range [][]byte{previous, Encode(previous, true)} {
		if _, _, err := Decode(old, Auto); err == nil {
			t.Fatal("接受旧版容器")
		}
	}
	for i := range MinBinary {
		if _, err := Parse(b[:i]); err == nil {
			t.Fatal(i)
		}
	}
	if HeaderSize != 31 || MinBinary != 48 || MaxBinary != 104857648 {
		t.Fatal("密文长度常量错误")
	}
}

// 检查文本兼容规则、非规范编码和跨格式回退
func TestBase32(t *testing.T) {
	b := vector(t)
	s := string(Encode(b, true))
	if s != "INLAG-AABAI-BQIBI-GA4EA-SCQLB-QGQ4D-YQCEJ-BGFAV-CYLRQ-GI2DP-YM3O2-BOMK6-DQ5QG-ZRWET-BYWEO-UGP27-DXBIB-D2ARE-PW4" {
		t.Fatal(s)
	}
	compact := string(Encode(b, false))
	if compact != strings.ReplaceAll(s, "-", "") {
		t.Fatal(compact)
	}
	for _, txt := range []string{s, compact, strings.ToLower(s), strings.ReplaceAll(s, "-", " \r\n\t")} {
		got, m, err := Decode([]byte(txt), Auto)
		if err != nil || m != Base32 || !bytes.Equal(got, b) {
			t.Fatal(err)
		}
	}
	for _, txt := range []string{"", s[4:], " " + s, "CV3-" + s, "CVX-" + s, s + "=", s + "0", s + "!", s + "Ａ", s[:len(s)-1] + "5", s[:len(s)-1]} {
		for _, mode := range []string{Auto, Base32} {
			if _, _, err := Decode([]byte(txt), mode); err == nil {
				t.Fatal(txt)
			}
		}
	}
	if _, _, err := Decode([]byte(s), Binary); err == nil {
		t.Fatal("跨格式回退")
	}
	if _, _, err := Decode(b, Base32); err == nil {
		t.Fatal("跨格式回退")
	}
}

// 检查可解析输入重新编码后能否还原同一容器, 避免执行昂贵的密钥派生
func FuzzDecode(f *testing.F) {
	b := vector(f)
	f.Add(b)
	f.Add(Encode(b, true))
	f.Add(Encode(b, false))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, _, err := Decode(data, Auto)
		if err != nil {
			return
		}
		again, _, err := Decode(Encode(got, true), Base32)
		if err != nil || !bytes.Equal(got, again) {
			t.Fatal("重新编码不一致")
		}
	})
}

// 检查单码容量边界和两种分组方式下的完整备用密文
func TestQRPage(t *testing.T) {
	data := make([]byte, maxQRBytes+1)
	copy(data, vector(t))
	if page, err := QRPage(data, true); err == nil || page != nil {
		t.Fatal("超限密文不应生成备份页")
	}
	data = data[:maxQRBytes]
	// 两种排版都必须使用无分组的 Base32 二维码
	code, err := qr.Encode(string(Encode(data, false)), qr.M)
	if err != nil {
		t.Fatal(err)
	}
	src := "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
	for _, grouped := range []bool{true, false} {
		page, err := QRPage(data, grouped)
		if err != nil {
			t.Fatal(err)
		}
		// 检查整个页面, 包括浏览器标题和不可见的元数据
		html := strings.ToLower(string(page))
		for _, marker := range []string{"cipher vault", "cipher_vault", "cipher-vault", "duckrand", "github.com"} {
			if strings.Contains(html, marker) {
				t.Fatalf("备份页含有项目标识 %q", marker)
			}
		}
		if !bytes.Contains(page, []byte(src)) ||
			!strings.Contains(string(page), "<pre>"+string(Encode(data, grouped))+"</pre>") {
			t.Fatal("二维码或备用密文缺失")
		}
	}
}
