# Cipher Vault

把恢复密钥、备用验证码等敏感信息加密成一串可以抄在纸上的文字，也可以直接加密 PDF、图片或其他文件。程序在本地离线运行，无需注册或配置。

**恢复时需要完整密文和主密码。** 程序不会保存主密码，忘记后无法找回。请先用下面的示例试一次，再备份真实数据。

## 开始使用

支持 Linux x86_64 和对应的 WSL 环境。以下两种方式任选一种。

**下载运行**　从仓库的 Releases 页面下载 `cipher_vault-linux-amd64`，在下载目录打开终端，执行：

```bash
install -m 755 cipher_vault-linux-amd64 ./cipher_vault
./cipher_vault help
```

**从源码编译**　安装 Go 1.26 或更高版本和 Make 后，在项目根目录执行：

```bash
make
cd dist
./cipher_vault help
```

## 试一次纸质备份

### 1. 加密文字

```bash
./cipher_vault encrypt
```

输入要保存的内容，最后**单独一行输入 `:end`**，然后按提示输入两次相同的主密码。输入密码时屏幕不会显示字符，按回车后才会显示星号。

```text
请输入明文 (单独一行 :end 结束):
备用验证码
1234 5678
8765 4321
:end

请输入主密码: ********
请确认主密码: ********

加密成功

================================================================
INLAF-NIRFZ-EKCVQ-KOUOP-TQUSF-KO256-TSN6L-INT46-PH5ZK-Z6655-MV6FN-VWIDW-PA7OV-GVQU7-PJFIX-IU3WW-BUCZT-KKYAC-TTLC7-MFFZD-KULYS-RNXQZ-O6ADD-CLHRM-PG3YH-IWQEA-7BG
================================================================
```

只抄两条分隔线之间的密文，换行抄写也可以。每次加密的结果都会不同。如果想少抄一些字符，用 `./cipher_vault encrypt --no-group` 可省略分组连字符。

### 2. 检查有没有抄错

```bash
./cipher_vault verify
```

对照纸张重新输入密文，单独一行输入 `:end`，再输入主密码。看到 **认证成功** 就说明密文和密码匹配，验证过程不会显示原文。

也可以直接用上面的示例密文练习。它的主密码是 `demo-vault-2026`，仅供演示。

### 3. 恢复原文

```bash
./cipher_vault decrypt
```

同样输入密文、`:end` 和主密码。使用上面的示例会看到：

```text
解密成功

备用验证码
1234 5678
8765 4321
```

密码输错可以直接重试。如果密文抄错了，按 `Ctrl+C` 退出后重新运行命令。

## 加密和恢复文件

假设当前目录有一个 `recovery.txt`。下面三条命令依次生成加密文件、验证它、恢复到新文件：

```bash
./cipher_vault encrypt -i recovery.txt
./cipher_vault verify -i recovery.txt.cv
./cipher_vault decrypt -i recovery.txt.cv -o restored.txt
```

如果想把文件内容加密成**可打印或手抄的文字**，加密时指定 `-f base32`。解密时会自动识别格式。

```bash
./cipher_vault encrypt -i recovery.txt -f base32 -o backup.txt
./cipher_vault decrypt -i backup.txt -o restored-from-paper.txt
```

- `-i` 指定输入文件，`-o` 指定新文件。单个文件最大 100 MiB。
- 加密后原文件仍然保留。解密必须指定输出文件，已有文件不会被覆盖。
- 在 WSL 中看到黄色权限警告时，程序仍会继续写入，其他用户可能读到恢复的明文。建议将明文保存到个人目录，例如 `-o "$HOME/restored.txt"`。

## 备份前请注意

- 使用独立的长主密码，与纸质密文分开保管。输入和恢复原文时注意避开录屏和终端日志。
- 请保留可用的程序副本。当前版本只支持 CV2，旧版备份请用对应版本恢复。
- 项目尚未经过独立安全审查。请实际恢复并核对内容，保留另一份可靠备份。
