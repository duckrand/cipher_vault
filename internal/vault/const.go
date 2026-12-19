package vault

const (
	raw        byte = 0          // 原始字节, 不转换
	hexLower   byte = 1          // 小写十六进制或纯数字
	hexUpper   byte = 2          // 大写十六进制
	hexMixed   byte = 3          // 混合大小写, 附带大写位置位图
	deflated   byte = 4          // 单个无字典 DEFLATE 数据流
	grouped    byte = 0x80       // 带固定组宽和分隔符
	digits          = 40         // 可无损打包的十六进制字符数
	packedSize      = digits / 2 // 每两个十六进制字符对应一个字节
	maskSize        = digits / 8 // 记录每个字符的大小写, 单位为字节
)
