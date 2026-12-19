package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 验证文件权限、读取上限和防覆盖行为
func TestStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := CheckOutput(path); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("abc"), nil); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal(stat, err)
	}
	for _, link := range []string{path, path + ".missing"} {
		name := link + ".link"
		if err := os.Symlink(link, name); err != nil {
			t.Fatal(err)
		}
		if CheckOutput(name) == nil || Write(name, nil, nil) == nil {
			t.Fatal("接受符号链接")
		}
	}
	if CheckOutput(path) == nil || Write(path, nil, nil) == nil {
		t.Fatal("允许覆盖")
	}
	if _, err := Read(path, 2); err == nil {
		t.Fatal("接受超限文件")
	}
	got, err := Read(path, 3)
	if err != nil || string(got) != "abc" {
		t.Fatal(err)
	}
}

// 模拟挂载忽略权限设置, 验证权限不符时必须成功发出警告才能继续写入
func TestOutputMode(t *testing.T) {
	var warning string
	warn := func(message string) error { warning = message; return nil }
	if err := checkMode(0600, warn); err != nil || warning != "" {
		t.Fatal(err, warning)
	}
	if err := checkMode(0777, nil); err == nil {
		t.Fatal("未提供警告处理时仍允许写入")
	}
	if err := checkMode(0777, warn); err != nil || !strings.Contains(warning, "0777") {
		t.Fatal(err, warning)
	}
}
