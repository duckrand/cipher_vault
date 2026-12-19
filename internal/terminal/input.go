package terminal

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

// 读取多行内容, 处理结束标记和转义, 并限制还原后的字节数
func Input(limit int) ([]byte, error) {
	// 原始输入还包含 CRLF、转义和结束标记, 因此与还原后的内容分别限长
	s := bufio.NewScanner(io.LimitReader(os.Stdin, int64(limit)*2+16))
	s.Buffer(nil, limit+len(escaped)+2)
	var data []byte
	first := true
	for s.Scan() {
		line := s.Bytes()
		if string(line) == end {
			return data, nil
		}
		if string(line) == escaped {
			line = line[1:]
		}
		// 只在内容行之间补 LF, 避免把结束标记前的回车计入明文
		if !first {
			data = append(data, '\n')
		}
		first = false
		if len(line) > limit-len(data) {
			clear(data)
			return nil, errors.New("交互输入超限")
		}
		data = append(data, line...)
	}
	clear(data)
	// 扫描失败和未输入结束标记都不能接受已读取的部分内容
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("读取交互输入失败：%w", err)
	}
	return nil, errors.New("交互输入缺少结束标记 :end")
}
