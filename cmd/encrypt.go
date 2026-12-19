package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"cipher_vault/internal/format"
	"cipher_vault/internal/storage"
	"cipher_vault/internal/terminal"
	"cipher_vault/internal/vault"
)

// 创建加密命令, 支持交互文本和文件输入
func NewEncryptCmd() *cobra.Command {
	var o options
	var noGroup bool
	c := &cobra.Command{Use: encryptName, Short: "加密文本或文件", RunE: func(c *cobra.Command, _ []string) error {
		// 设置默认参数
		setEncryptDefaults(c, &o)

		// 校验加密参数
		if err := validateEncryptOptions(c, &o, noGroup); err != nil {
			return err
		}

		// 读取明文
		plain, err := o.read(c, format.MaxPlain)
		if err != nil {
			return err
		}
		defer clear(plain)

		if !c.Flags().Changed("input") {
			fmt.Fprintln(os.Stderr)
		}

		// 输入主密码
		pwd, err := terminal.Password(true)
		if err != nil {
			return err
		}
		defer clear(pwd)

		// 执行加密
		b, err := vault.Encrypt(plain, pwd)
		if err != nil {
			return err
		}

		// 输出密文
		switch o.mode {
		case format.QR:
			b, err = format.QRPage(b, !noGroup)
			if err != nil {
				return err
			}
		case format.Base32:
			b = format.Encode(b, !noGroup)
			if o.output == "" {
				b = append(b, '\n')
				// 分隔线仅用于终端展示, 重定向时保留可直接解码的文本
				if term.IsTerminal(int(os.Stdout.Fd())) {
					return printCiphertext(b)
				}
			}
		}
		return o.write(b, ", 将继续写入密文。请检查文件访问权限。")
	}}
	c.Flags().BoolVar(&noGroup, "no-group", false, "省略 Base32 正文中的分组连字符")
	o.inputFlag(c)
	o.outputFlag(c)
	c.Flags().StringVarP(&o.mode, "format", "f", "", "binary、base32 或 qr (离线备份页)，文件默认 binary，交互默认 base32")
	return c
}

// 根据输入方式和加密格式设置默认格式及输出路径
func setEncryptDefaults(c *cobra.Command, o *options) {
	file := c.Flags().Changed("input")
	// 仅在省略格式时应用默认值, 显式传入空值也应报错
	if !c.Flags().Changed("format") {
		o.mode = format.Base32
		if file {
			o.mode = format.Binary
		}
	}

	// 文件输入省略 -o 时, 在原文件名后追加对应格式的后缀
	if file && !c.Flags().Changed("output") {
		o.output = o.input + binarySuffix
		switch o.mode {
		case format.QR:
			o.output = o.input + qrSuffix
		case format.Base32:
			o.output = o.input + textSuffix
		}
	}
}

// 在读取明文和主密码前检查参数组合及输出路径
func validateEncryptOptions(c *cobra.Command, o *options, noGroup bool) error {
	file := c.Flags().Changed("input")
	if o.mode != format.Binary && o.mode != format.Base32 && o.mode != format.QR {
		return errors.New("加密格式须为 binary、base32 或 qr")
	}

	// 交互输入没有文件名可供推导, 二维码备份页需要指定保存路径
	if o.mode == format.QR && !file && o.output == "" {
		return errors.New("请用 -o backup.html 指定二维码备份页")
	}

	// 分组仅影响 Base32 文本, 包括二维码下方的备用密文
	if noGroup && o.mode == format.Binary {
		return errors.New("--no-group 仅适用于 base32 或 qr")
	}

	// 默认路径和显式指定的路径都要检查, 避免覆盖已有文件
	if file || c.Flags().Changed("output") {
		return storage.CheckOutput(o.output)
	}
	return nil
}

// 在终端中突出显示可复制的 Base32 密文
func printCiphertext(b []byte) error {
	if err := terminal.WriteStyled(os.Stderr, terminal.GreenBold, []byte("\n加密成功\n\n")); err != nil {
		return err
	}
	if err := terminal.WriteStyled(os.Stdout, terminal.Gray, []byte(separator+"\n")); err != nil {
		return err
	}
	if err := terminal.WriteStyled(os.Stdout, terminal.Bold, b); err != nil {
		return err
	}
	return terminal.WriteStyled(os.Stdout, terminal.Gray, []byte(separator+"\n\n"))
}
