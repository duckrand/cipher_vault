package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// 在读取密码前检查输出目录和目标路径是否可用
func CheckOutput(path string) error {
	if path == "" {
		return errors.New("输出路径不能为空")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		return errors.New("输出路径已存在，拒绝覆盖")
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil || !dir.IsDir() {
		return errors.New("输出目录不可用")
	}
	return nil
}

// 权限不符时先告警, 无法向用户提示风险时停止写入
func checkMode(mode os.FileMode, warn func(string) error) error {
	if mode.Perm() == fileMode {
		return nil
	}
	if warn == nil {
		return errors.New("文件系统未提供 0600 权限, 无法发出警告")
	}
	return warn(fmt.Sprintf("无法设置 0600 权限, 当前权限为 %04o", mode.Perm()))
}

// 独占创建输出文件, 写入失败时尽力清理残留
func Write(path string, data []byte, warn func(string) error) error {
	// 路径预检后仍可能出现同名文件或符号链接, 最终用独占创建防止覆盖
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return fmt.Errorf("独占创建输出失败：%w", err)
	}
	// 部分挂载会忽略创建权限, 写入敏感内容前必须核对实际权限
	stat, err := f.Stat()
	if err == nil && stat.Mode().Perm() != fileMode {
		// 某些挂载即使 chmod 成功也会忽略权限, 以文件描述符复查结果为准
		chmodErr := f.Chmod(fileMode)
		current, statErr := f.Stat()
		if statErr != nil {
			err = errors.Join(chmodErr, statErr)
		} else if modeErr := checkMode(current.Mode(), warn); modeErr != nil {
			err = errors.Join(chmodErr, modeErr)
		}
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		// 清理前核对文件身份, 若路径已指向其他文件则跳过删除
		if current, e := os.Lstat(path); e == nil && stat != nil && os.SameFile(stat, current) {
			err = errors.Join(err, os.Remove(path))
		}
		return fmt.Errorf("写入失败：%w", err)
	}
	return nil
}
