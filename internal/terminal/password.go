package terminal

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

// 从控制终端读取主密码, 加密时要求再次输入确认
func Password(confirm bool) ([]byte, error) {
	// 标准输入可能承载待处理内容, 打开控制终端失败时禁止回退到标准输入
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return nil, errors.New("无可用控制终端，无法安全读取主密码")
	}
	defer tty.Close()
	for {
		pwd, err := readPassword(tty, "请输入主密码: ")
		if err != nil || !confirm {
			return pwd, err
		}
		again, err := readPassword(tty, "请确认主密码: ")
		if err != nil {
			clear(pwd)
			return nil, err
		}
		match := subtle.ConstantTimeCompare(pwd, again) == 1
		// 每轮立即清理确认值和不匹配的主密码, 避免重试时累积敏感数据
		clear(again)
		if match {
			return pwd, nil
		}
		clear(pwd)
		if err := PrintError(errors.New("两次主密码不一致")); err != nil {
			return nil, err
		}
	}
}

// 无回显地读取主密码, 空输入时重复当前提示
func readPassword(tty *os.File, prompt string) ([]byte, error) {
	for {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(tty.Fd()))
		// 回车后才显示固定长度的占位符, 避免暴露密码长度
		if err == nil && len(b) > 0 {
			fmt.Fprint(os.Stderr, passwordMask)
		}
		fmt.Fprintln(os.Stderr)
		if err != nil {
			clear(b)
			return nil, errors.New("控制终端读取主密码失败")
		}
		if len(b) == 0 {
			if err := PrintError(errors.New("主密码不能为空")); err != nil {
				return nil, err
			}
			continue
		}
		// 保留终端返回的密码字节, 包括首尾空格, 避免改变密钥派生结果
		return b, nil
	}
}
