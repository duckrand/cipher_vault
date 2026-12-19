package main

import (
	"os"

	"cipher_vault/cmd"
)

// 执行命令, 失败时以状态码 1 退出
func main() {
	if cmd.Execute() != nil {
		os.Exit(1)
	}
}
