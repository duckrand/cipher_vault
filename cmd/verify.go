package cmd

import (
	"os"

	"github.com/spf13/cobra"

	"cipher_vault/internal/format"
	"cipher_vault/internal/terminal"
)

// 创建只报告认证结果的验证命令
func NewVerifyCmd() *cobra.Command {
	o := options{mode: format.Auto}
	c := &cobra.Command{Use: "verify", Short: "认证密码和密文，不输出明文", RunE: func(c *cobra.Command, _ []string) error {
		b, _, err := o.decode(c)
		if err != nil {
			return err
		}
		if _, err := authenticate(b, true); err != nil {
			return err
		}
		return terminal.WriteStyled(os.Stdout, terminal.GreenBold, []byte("认证成功\n"))
	}}
	o.ciphertext(c)
	return c
}
