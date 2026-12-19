package format

import "cipher_vault/internal/crypto"

const (
	Magic       = "CV"                            // 二进制协议标识
	Version     = 2                               // 二进制版本字节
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
