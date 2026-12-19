package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"cipher_vault/internal/format"
	"cipher_vault/internal/storage"
	"cipher_vault/internal/terminal"
)

// 保存单个命令的输入、输出和编码选项
type options struct {
	input  string // 输入文件, 例如 backup.cv
	output string // 输出文件, 例如 restored.pdf
	text   string // Base32 密文, 例如 INLAE-AABAI-…
	mode   string // 编码, 例如 base32
}

// 注册并执行子命令, 统一向标准错误输出错误信息
func Execute() error {
	root := &cobra.Command{
		Use:           appName,
		Short:         "离线文本和文件认证加密",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.CompletionOptions.DisableDefaultCmd = true

	root.AddCommand(
		NewEncryptCmd(), // 加密交互文本或文件
		NewDecryptCmd(), // 解密交互密文或文件
		NewVerifyCmd(),  // 验证密码与密文认证标签, 不输出明文
		NewInfoCmd(),    // 读取未认证的公开头部信息, 无需密码
		NewVersionCmd(), // 输出程序版本、Git commit、构建时间、Go 版本、平台及支持的协议
	)
	root.InitDefaultHelpCmd()

	help, _, _ := root.Find([]string{"help"})
	help.Short = "查看命令帮助"
	help.Use = "help [命令]"
	help.Long = "查看指定命令的使用方法"

	root.SetHelpFunc(func(c *cobra.Command, _ []string) {
		fmt.Fprintf(os.Stdout, "%s\n用法  %s\n", c.Short, c.CommandPath())
		if c.HasSubCommands() {
			fmt.Fprintln(os.Stdout, "子命令")
			for _, sub := range c.Commands() {
				fmt.Fprintf(os.Stdout, "  %-10s %s\n", sub.Name(), sub.Short)
			}
		}
		fmt.Fprint(os.Stdout, c.Flags().FlagUsages())
		if c.Name() == encryptName || c.Name() == decryptName {
			fmt.Fprintln(os.Stdout, "请使用高熵长口令, 避免录屏、终端日志和不可信主机。")
		}
	})

	for _, c := range append([]*cobra.Command{root}, root.Commands()...) {
		c.Flags().BoolP("help", "h", false, "查看帮助")
		// 仅 help 接受命令名作为位置参数, 避免其他命令误收明文或密码
		if c != help {
			c.Args = func(_ *cobra.Command, args []string) error {
				if len(args) > 0 {
					return errors.New("不接受位置参数")
				}
				return nil
			}
		}
		c.SetFlagErrorFunc(func(_ *cobra.Command, _ error) error { return errors.New("参数错误，请查看帮助") })
	}
	root.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
	err := root.Execute()
	if err != nil {
		return errors.Join(err, terminal.PrintError(err))
	}
	return err
}

// 绑定输入文件路径
func (o *options) inputFlag(c *cobra.Command) {
	c.Flags().StringVarP(&o.input, "input", "i", "", "输入文件")
}

// 绑定待创建的输出文件路径
func (o *options) outputFlag(c *cobra.Command) {
	c.Flags().StringVarP(&o.output, "output", "o", "", "输出文件，禁止覆盖")
}

// 为接收密文的命令绑定文件和文本输入参数
func (o *options) ciphertext(c *cobra.Command) {
	o.inputFlag(c)
	c.Flags().StringVarP(&o.text, "text", "t", "", "Base32 密文")
}

// 按字节上限读取文件、命令行密文或交互内容
func (o *options) read(c *cobra.Command, limit int) ([]byte, error) {
	if c.Flags().Changed("input") {
		return storage.Read(o.input, limit)
	}
	if c.Flags().Changed("text") {
		if len(o.text) > limit {
			return nil, errors.New("密文超限")
		}
		return []byte(o.text), nil
	}
	label := "密文"
	if c.Name() == encryptName {
		label = "明文"
	}
	fmt.Fprintf(os.Stderr, "请输入%s (单独一行 :end 结束):\n", label)
	return terminal.Input(limit)
}

// 校验输入选项并返回二进制容器和实际编码
func (o *options) decode(c *cobra.Command) ([]byte, string, error) {
	if c.Flags().Changed("input") && c.Flags().Changed("text") {
		return nil, "", errors.New("--input 和 --text 不能同时使用")
	}
	if o.mode != format.Auto && o.mode != format.Binary && o.mode != format.Base32 {
		return nil, "", errors.New("解密格式须为 auto、binary 或 base32")
	}
	// 自动识别前需容纳带分隔符的文本, 解码后再按二进制上限校验
	limit := format.MaxText
	if o.mode == format.Binary {
		limit = format.MaxBinary
	}
	data, err := o.read(c, limit)
	if err != nil {
		return nil, "", err
	}
	return format.Decode(data, o.mode)
}

// 将结果写入指定的新文件, 未指定路径时写入标准输出
func (o *options) write(b []byte, permissionWarning string) error {
	if o.output != "" {
		return storage.Write(o.output, b, func(message string) error {
			return terminal.PrintWarning(message + permissionWarning)
		})
	}
	_, err := os.Stdout.Write(b)
	return err
}
