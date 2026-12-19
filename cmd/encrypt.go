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
		file := c.Flags().Changed("input")
		// 仅在省略格式时应用默认值, 显式传入空值也应报错
		if !c.Flags().Changed("format") {
			o.mode = format.Base32
			if file {
				o.mode = format.Binary
			}
		}
		if o.mode != format.Binary && o.mode != format.Base32 {
			return errors.New("加密格式须为 binary 或 base32")
		}
		if noGroup && o.mode != format.Base32 {
			return errors.New("--no-group 仅适用于 Base32 输出")
		}
		if file && !c.Flags().Changed("output") {
			o.output = o.input + binarySuffix
			if o.mode == format.Base32 {
				o.output = o.input + textSuffix
			}
		}
		if file || c.Flags().Changed("output") {
			if err := storage.CheckOutput(o.output); err != nil {
				return err
			}
		}
		plain, err := o.read(c, format.MaxPlain)
		if err != nil {
			return err
		}
		defer clear(plain)
		if !file {
			fmt.Fprintln(os.Stderr)
		}
		pwd, err := terminal.Password(true)
		if err != nil {
			return err
		}
		defer clear(pwd)
		b, err := vault.Encrypt(plain, pwd)
		if err != nil {
			return err
		}
		if o.mode == format.Base32 {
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
	c.Flags().StringVarP(&o.mode, "format", "f", "", "binary 或 base32，文件默认 binary，交互默认 base32")
	return c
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
