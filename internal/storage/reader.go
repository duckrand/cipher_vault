package storage

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// 在指定字节上限内读取整个普通文件
func Read(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开输入失败：%w", err)
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > int64(limit) {
		return nil, errors.New("输入须为未超限的普通文件")
	}
	// 多读一个字节检测文件增长, 读取不足原长度则说明文件缩短或读取失败
	b := make([]byte, stat.Size()+1)
	n, err := io.ReadFull(f, b)
	if (err != io.EOF && err != io.ErrUnexpectedEOF) || n != len(b)-1 {
		clear(b)
		return nil, errors.New("读取失败或文件大小发生变化")
	}
	return b[:n], nil
}
