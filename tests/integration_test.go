package tests

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"cipher_vault/cmd"
)

// 让测试子进程运行真实命令入口, 以便检查退出码
func TestMain(m *testing.M) {
	if os.Getenv("CV_TEST_CHILD") == "1" {
		if cmd.Execute() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// 在有无控制终端的环境中检查交互、输出分流和失败行为
func TestCLI(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	vector, err := os.ReadFile("testdata/vector.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "vector"), vector, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(code int, input string, args ...string) (string, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var c *exec.Cmd
		if input == "" {
			c = exec.CommandContext(ctx, exe, args...)
			c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		} else {
			// 将被测进程 stdout 单独保存, 伪终端只接收提示及错误
			c = exec.CommandContext(ctx, "script", "-qef", "-E", "never", "-c", `exec "$TEST_BIN" `+strings.Join(args, " ")+" >result", "/dev/null")
			c.Stdin = strings.NewReader(input)
		}
		c.Dir = dir
		c.Env = append(os.Environ(), "CV_TEST_CHILD=1", "TEST_BIN="+exe)
		var out, log bytes.Buffer
		c.Stdout = &out
		c.Stderr = &log
		err := c.Run()
		if c.ProcessState == nil || c.ProcessState.ExitCode() != code {
			t.Fatalf("%v %v %s %s", args, err, out.String(), log.String())
		}
		if input != "" {
			data, err := os.ReadFile(filepath.Join(dir, "result"))
			if err != nil {
				t.Fatal(err)
			}
			return string(data), out.String() + log.String()
		}
		return out.String(), log.String()
	}
	out, log := run(0, "", "info", "-i", "vector")
	if !strings.Contains(out, "未认证") || strings.Contains(out, "测试") || log != "" {
		t.Fatal(out, log)
	}
	for _, args := range [][]string{{"decrypt", "-i", "vector"}, {"decrypt", "-t", "INLA!"}, {"verify", "-i", "vector", "-t", "x"}, {"encrypt", "--password", "fake"}, {"encrypt", "-t", "hello"}, {"encrypt", "-f", "binary", "--no-group"}, {"verify", "-i", "vector"}, {"info", "-i", "vector", "-o", "x"}} {
		out, log = run(1, "", args...)
		if out != "" || strings.Contains(log, "\x1b") || !strings.Contains(log, "错误") {
			t.Fatal(args, out, log)
		}
	}
	out, log = run(1, "", "encrypt")
	if out != "" || !strings.Contains(log, "缺少结束标记 :end") {
		t.Fatal(out, log)
	}
	// Linux 读取目录会返回错误, 用它区分扫描失败与正常到达输入末尾
	dirInput, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirInput.Close()
	child := exec.Command(exe, "encrypt")
	child.Env = append(os.Environ(), "CV_TEST_CHILD=1")
	child.Stdin = dirInput
	if result, err := child.CombinedOutput(); err == nil || !bytes.Contains(result, []byte("读取交互输入失败")) {
		t.Fatalf("未报告扫描错误：%v %s", err, result)
	}
	for _, command := range []string{"decrypt", "verify", "info"} {
		_, log = run(1, "", command)
		if !strings.HasPrefix(log, "请输入密文 (单独一行 :end 结束):") {
			t.Fatal(command, log)
		}
	}
	pwd := " demo CV3 \n"
	// 模拟二维码损坏后直接使用下方的备用密文恢复
	run(1, "", "encrypt", "-f", "qr")
	run(0, "纸质备份\n:end\n"+pwd+pwd, "encrypt", "-f", "qr", "-o", "backup.html")
	page, err := os.ReadFile(filepath.Join(dir, "backup.html"))
	if err != nil {
		t.Fatal(err)
	}
	_, tail, start := strings.Cut(string(page), "<pre>")
	backup, _, end := strings.Cut(tail, "</pre>")
	if !start || !end || strings.Contains(string(page), "纸质备份") || strings.Contains(string(page), strings.TrimSpace(pwd)) {
		t.Fatal("备份页缺少密文或泄露了输入")
	}
	out, log = run(0, backup+"\n:end\n"+pwd, "decrypt")
	if out != "纸质备份" {
		t.Fatal(out, log)
	}

	out, log = run(0, "wrong\n"+pwd, "verify", "-i", "vector")
	if out != "认证成功\n" || strings.Contains(log, "测试") || strings.Contains(log, "demo") || strings.Count(log, "请输入主密码: ") != 2 {
		t.Fatal(out, log)
	}
	// 失败后只重输主密码, 文件只写入一次认证成功的明文
	out, log = run(0, "wrong\n\n"+pwd, "decrypt", "-i", "vector", "-o", "restored")
	if out != "" || !strings.Contains(log, "密码错误或密文损坏") || !strings.Contains(log, "主密码不能为空") || strings.Count(log, "请输入主密码: ") != 3 {
		t.Fatal(out, log)
	}
	restored, err := os.ReadFile(filepath.Join(dir, "restored"))
	if err != nil || string(restored) != "测试\nCV3" {
		t.Fatal(err, string(restored))
	}
	out, log = run(0, "0000"+strings.Repeat("Ab9F", 9)+"\n:end\n"+pwd+pwd, "encrypt", "--no-group")
	if !strings.HasPrefix(out, "INLA") || strings.Contains(out, "-") {
		t.Fatal(out, log)
	}
	out, log = run(0, out+":end\n"+pwd, "decrypt")
	if out != "0000"+strings.Repeat("Ab9F", 9) {
		t.Fatal(out, log)
	}
	out, log = run(0, "中文\n::end\n\n:end\n"+pwd+"\n"+pwd, "encrypt")
	if strings.ContainsAny(out, "=\x1b") || !strings.HasPrefix(out, "INLA") || strings.Contains(log, "demo") || strings.Count(log, "请确认主密码: ") != 2 {
		t.Fatal(out, log)
	}
	out, log = run(0, out+"\n:end\n"+pwd, "decrypt")
	log = strings.ReplaceAll(log, "\r\n", "\n")
	if out != "中文\n:end\n" || log != "请输入密文 (单独一行 :end 结束):\n\n请输入主密码: ********\n\x1b[1;32m\n解密成功\n\n\x1b[0m" {
		t.Fatal(out, log)
	}

}

// 让标准输出和标准错误同时连接伪终端, 检查样式和明文边界
func TestTerminalStyles(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(command, input string, code int) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "script", "-qef", "-E", "never", "-c", `exec "$TEST_BIN" `+command, "/dev/null")
		c.Env = append(os.Environ(), "CV_TEST_CHILD=1", "TEST_BIN="+exe)
		c.Stdin = strings.NewReader(input)
		b, err := c.CombinedOutput()
		if c.ProcessState == nil || c.ProcessState.ExitCode() != code {
			t.Fatalf("%v %s", err, b)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	log := run("encrypt", "示例\n:end\n\na\nb\nabc\nabc\n", 0)
	if !strings.HasPrefix(log, "请输入明文 (单独一行 :end 结束):") || !strings.Contains(log, "主密码不能为空") || !strings.Contains(log, "\x1b[31m\n错误: 两次主密码不一致\n\n\x1b[0m请输入主密码: ") {
		t.Fatal(log)
	}
	line := "\x1b[90m" + strings.Repeat("=", 64) + "\n"
	_, body, ok := strings.Cut(log, "\x1b[1;32m\n加密成功\n\n\x1b[0m"+line+"\x1b[0m\x1b[1m")
	ciphertext, end, found := strings.Cut(body, "\n\x1b[0m")
	if !ok || !found || !strings.HasPrefix(ciphertext, "INLA") || end != line+"\n\x1b[0m" {
		t.Fatal(log)
	}
	log = run("verify", ciphertext+"\n:end\nwrong\nabc\n", 0)
	if !strings.Contains(log, "\x1b[31m\n错误: 密码错误或密文损坏\n\n\x1b[0m") || !strings.HasSuffix(log, "\x1b[1;32m认证成功\n\x1b[0m") {
		t.Fatal(log)
	}
	log = run("decrypt", ciphertext+"\n:end\nwrong\nabc\n", 0)
	if strings.Count(log, "请输入主密码: ") != 2 || !strings.HasSuffix(log, "\x1b[1;32m\n解密成功\n\n\x1b[0m示例\n\n") {
		t.Fatal(log)
	}
}
