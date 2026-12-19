package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"cipher_vault/internal/format"
	"cipher_vault/internal/vault"
)

// 创建无需密码即可查看公开头部的命令
func NewInfoCmd() *cobra.Command {
	o := options{mode: format.Auto}
	c := &cobra.Command{Use: "info", Short: "显示未认证的公开头部", RunE: func(c *cobra.Command, _ []string) error {
		b, mode, err := o.decode(c)
		if err != nil {
			return err
		}
		info, err := vault.Info(b, mode)
		if err != nil {
			return err
		}
		_, err = fmt.Print(info)
		return err
	}}
	o.ciphertext(c)
	return c
}
