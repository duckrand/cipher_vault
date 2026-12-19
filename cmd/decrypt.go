package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"cipher_vault/internal/crypto"
	"cipher_vault/internal/format"
	"cipher_vault/internal/storage"
	"cipher_vault/internal/terminal"
	"cipher_vault/internal/vault"
)

// 创建解密命令, 认证成功后才输出明文
func NewDecryptCmd() *cobra.Command {
	var o options
	c := &cobra.Command{Use: decryptName, Short: "认证并解密，文件输入须指定输出", RunE: func(c *cobra.Command, _ []string) error {
		// 文件可能包含任意二进制明文, 要求明确指定去向, 避免直接写入终端
		if c.Flags().Changed("input") && o.output == "" {
			return errors.New("文件解密必须指定 --output")
		}
		if c.Flags().Changed("output") {
			if err := storage.CheckOutput(o.output); err != nil {
				return err
			}
		}
		b, _, err := o.decode(c)
		if err != nil {
			return err
		}
		interactive := !c.Flags().Changed("input") && !c.Flags().Changed("text")
		if interactive {
			fmt.Fprintln(os.Stderr)
		} else if o.output == "" {
			fmt.Fprintln(os.Stderr, "明文将写入标准输出，请避免录屏、终端日志和不可信主机。")
		}
		plain, err := authenticate(b, false)
		if err != nil {
			return err
		}
		defer clear(plain)
		// 只有完整认证成功后才能创建输出文件或向标准输出写入明文
		if interactive && o.output == "" {
			if err := terminal.WriteStyled(os.Stderr, terminal.GreenBold, []byte("\n解密成功\n\n")); err != nil {
				return err
			}
		}
		if err := o.write(plain, ", 将继续写入明文。其他用户可能读取该文件。"); err != nil {
			return err
		}
		// 只为终端补齐空行, 文件和管道中的明文保持原始字节
		if o.output == "" && term.IsTerminal(int(os.Stdout.Fd())) {
			suffix := "\n\n"
			if len(plain) == 0 || plain[len(plain)-1] == '\n' {
				suffix = "\n"
			}
			_, err = os.Stdout.WriteString(suffix)
		}
		return err
	}}
	o.outputFlag(c)
	o.ciphertext(c)
	c.Flags().StringVarP(&o.mode, "format", "f", format.Auto, "auto、binary 或 base32")
	return c
}

// 复用已解析的密文, 仅在认证失败时重新读取主密码
func authenticate(data []byte, verifyOnly bool) ([]byte, error) {
	for {
		pwd, err := terminal.Password(false)
		if err != nil {
			return nil, err
		}
		var plain []byte
		if verifyOnly {
			err = vault.Verify(data, pwd)
		} else {
			plain, err = vault.Decrypt(data, pwd)
		}
		clear(pwd)
		if !errors.Is(err, crypto.ErrAuthentication) {
			return plain, err
		}
		if err := terminal.PrintError(err); err != nil {
			return nil, err
		}
	}
}
