package crypto

import "crypto/rand"

// 用密码学安全的随机字节填满缓冲区
func Random(b []byte) error { _, err := rand.Read(b); return err }
