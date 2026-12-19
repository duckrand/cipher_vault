package cmd

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"

	"cipher_vault/internal/format"
	"cipher_vault/internal/version"
)

// 创建显示构建信息和支持协议的版本命令
func NewVersionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "查看版本和构建信息", RunE: func(*cobra.Command, []string) error {
		_, err := fmt.Printf("%s %s\nGit 提交 %s\n构建时间 %s\nGo 版本 %s\n平台 %s/%s\n支持协议 CV%d\n", appName, version.Version, version.GitCommit, version.BuildTime, runtime.Version(), runtime.GOOS, runtime.GOARCH, format.Version)
		return err
	}}
}
