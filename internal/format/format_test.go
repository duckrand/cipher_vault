package format

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// 还原公开测试向量中的二进制容器
func vector(t testing.TB) []byte {
	t.Helper()
	b, err := hex.DecodeString("435602000102030405060708090a0b0c0d0e0f101112131415161718191a1bac9e6b89718d157c7ad8f95dff4ab9ba2f39e39cf6367f6f64d07b")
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
	for i := range MinBinary {
		if _, err := Parse(b[:i]); err == nil {
			t.Fatal(i)
		}
	}
	if HeaderSize != 31 || MinBinary != 48 || MaxBinary != 104857648 {
		t.Fatal("CV2 长度常量错误")
	}
}

// 检查文本兼容规则、非规范编码和跨格式回退
func TestBase32(t *testing.T) {
	b := vector(t)
	s := string(Encode(b, true))
	if s != "INLAE-AABAI-BQIBI-GA4EA-SCQLB-QGQ4D-YQCEJ-BGFAV-CYLRQ-GI2DO-WJ424-JOGGR-K7D23-D4V37-2KXG5-C6OPD-TT3DM-73PMT-IHW" {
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
	for _, txt := range []string{"", s[4:], " " + s, "CV2-" + s, "CVX-" + s, s + "=", s + "0", s + "!", s + "Ａ", s[:len(s)-1] + "X", s[:len(s)-1]} {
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
