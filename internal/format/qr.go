package format

import (
	"encoding/base64"
	"fmt"

	"rsc.io/qr"
)

// 生成包含 Base32 二维码和手抄文本的离线备份页
func QRPage(data []byte, grouped bool) ([]byte, error) {
	// 在 Base32 编码前限制大小, 避免为大文件分配额外内存
	if len(data) > maxQRBytes {
		return nil, fmt.Errorf("密文为 %d 字节, 单个二维码最多容纳 %d 字节, 请减少内容或使用 -f base32", len(data), maxQRBytes)
	}
	// 二维码始终省略分组符以节省容量, 扫码结果可直接粘贴解密
	text := Encode(data, false)
	code, err := qr.Encode(string(text), qr.M)
	if err != nil {
		return nil, fmt.Errorf("生成二维码失败: %w", err)
	}
	if grouped {
		text = Encode(data, true)
	}
	// 页面仅插入受限字符集的图片数据和密文, 不写入原文、文件名或主密码
	return fmt.Appendf(nil, qrPage, base64.StdEncoding.EncodeToString(code.PNG()), text), nil
}
