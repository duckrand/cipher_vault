package terminal

const (
	Bold      = "\x1b[1m"    // 加粗密文, 保留终端默认前景色
	GreenBold = "\x1b[1;32m" // 绿色加粗的成功提示
	Gray      = "\x1b[90m"   // 灰色分隔线
	Yellow    = "\x1b[33m"   // 黄色警告提示
	Red       = "\x1b[31m"   // 红色错误提示
	reset     = "\x1b[0m"    // 恢复终端默认样式

	passwordMask = "********" // 固定长度的密码占位符
	end          = ":end"     // 单独成行时结束交互输入
	escaped      = "::end"    // 单独成行时还原为字面文本 :end
)
