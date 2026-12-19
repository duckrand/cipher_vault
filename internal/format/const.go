package format

import "cipher_vault/internal/crypto"

const (
	Magic       = "CV"                            // 二进制协议标识
	Version     = 3                               // 二进制版本字节
	saltOffset  = len(Magic) + 1                  // 版本字节之后为随机盐
	nonceOffset = saltOffset + crypto.SaltSize    // 随机数在盐之后
	HeaderSize  = nonceOffset + crypto.NonceSize  // 参与认证的完整头部长度, 单位为字节
	MinBinary   = HeaderSize + 1 + crypto.TagSize // 空内容也包含一个加密的类型字节
	MaxPlain    = 100 << 20                       // 原始明文的字节数上限(100 MiB)
	MaxBinary   = MaxPlain + MinBinary            // 二进制容器的字节数上限, 含头部、类型和认证标签
	MaxText     = 200 << 20                       // Base32 输入的字节数上限(200 MiB), 含分隔符
	maxSymbols  = (MaxBinary*8 + 4) / 5           // Base32 正文的有效字符数上限, 每 5 位编码为一个字符, 向上取整
	groupSize   = 5                               // Base32 输出时每组的字符数
	Auto        = "auto"                          // 根据起始字节自动识别密文格式
	Binary      = "binary"                        // 直接使用二进制容器
	Base32      = "base32"                        // 使用容器的 Base32 文本表示
)

// 二维码常量
const (
	QR         = "qr"         // 包含二维码和 Base32 密文的打印页
	maxQRBytes = 3391 * 5 / 8 // M 级纠错最多容纳 3391 个 Base32 字符, 每个字符承载 5 位
	qrPage     = `<!doctype html>
<html lang="zh-CN">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
<title>Cipher Vault · 离线备份</title>
<style>
@page { size: A4; margin: 12mm }
body { margin: 0 auto; max-width: 180mm; padding: 6mm; color: #141c27; background: white; font: 14px system-ui,sans-serif }
header { display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid; padding-bottom: 2mm }
strong { font-size: 18px }
img { display: block; margin: 3mm auto; width: 94mm; max-width: 100%%; image-rendering: pixelated }
h1 { font-size: 14px; margin: 0; border-top: 1px solid; padding: 3mm 0 2mm }
pre { margin: 0; font: 14px/1.5 monospace; white-space: pre-wrap; overflow-wrap: anywhere; user-select: all }
@media print { body { padding: 0 } pre { font: 8pt/1.15 "Courier New", monospace } }
</style>
<header><strong>Cipher Vault</strong></header>
<img alt="Base32 密文二维码" src="data:image/png;base64,%s">
<h1>Base32 密文</h1>
<pre>%s</pre>
</html>
` // 自包含打印页, 图片和文本均由本地生成
)
