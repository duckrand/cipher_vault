package terminal

import (
	"errors"
	"os"

	"golang.org/x/term"
)

// 仅在目标流连接终端时启用样式, 分段写入避免复制整份密文
func WriteStyled(dst *os.File, style string, data []byte) error {
	if !term.IsTerminal(int(dst.Fd())) {
		_, err := dst.Write(data)
		return err
	}
	if _, err := dst.WriteString(style); err != nil {
		return err
	}
	_, err := dst.Write(data)
	// 内容写入失败时也尝试恢复终端样式
	_, resetErr := dst.WriteString(reset)
	return errors.Join(err, resetErr)
}

// 用红色显示错误提示
func PrintError(err error) error {
	return printMessage(Red, "错误", err.Error())
}

// 用黄色显示允许继续操作的警告
func PrintWarning(message string) error {
	return printMessage(Yellow, "警告", message)
}

// 错误和警告共用行距与标签格式, 重定向时只输出一行纯文本
func printMessage(style, label, text string) error {
	message := label + ": " + text + "\n"
	if term.IsTerminal(int(os.Stderr.Fd())) {
		message = "\n" + message + "\n"
	}
	return WriteStyled(os.Stderr, style, []byte(message))
}
