package vault

// 校验密码和密文, 只返回认证结果
func Verify(data, password []byte) error {
	// GCM 认证成功时也会产生明文, 用完立即清理
	plain, err := Decrypt(data, password)
	clear(plain)
	return err
}
