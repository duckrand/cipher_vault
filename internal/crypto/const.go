package crypto

const (
	KeySize     = 32     // AES-256 密钥长度, 单位为字节
	SaltSize    = 16     // Argon2id 随机盐长度, 单位为字节
	NonceSize   = 12     // GCM 随机数长度, 单位为字节
	TagSize     = 16     // GCM 认证标签长度, 单位为字节
	MemoryKiB   = 262144 // Argon2id 固定内存成本, 单位为 KiB
	Iterations  = 3      // Argon2id 固定迭代次数
	Parallelism = 4      // Argon2id 固定并行度
)
