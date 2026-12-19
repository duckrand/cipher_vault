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
INLAG-MRB5S-P6VZT-PCOJ7-JVCIB-XK6N7-5F5HN-SQUAK-PFF5A-CIHJM-N2PSU-OHX3B-GTWX4-I24HY-ASYER-QQ2CV-VQBQA-FBUSI-YDXG2-R3YQ2-V6FMC-TAAVS-7EPER-HXBWE-GS6S2-N2MCR-EZK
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
./cipher_vault encrypt -i recovery.txt -f base32 -o recovery_backup.txt
./cipher_vault decrypt -i recovery_backup.txt -o restored-from-paper.txt
```

- `-i` 指定输入文件，`-o` 指定新文件。单个文件最大 100 MiB。
- 加密后原文件仍然保留。解密必须指定输出文件，已有文件不会被覆盖。
- 在 WSL 中看到黄色权限警告时，程序仍会继续写入，其他用户可能读到恢复的明文。建议将明文保存到个人目录，例如 `-o "$HOME/restored.txt"`。

## 打印二维码备份

从文件生成备份页：

```bash
./cipher_vault encrypt -i recovery.txt -f qr -o recovery_backup.html
```

也可以直接输入文字，单独一行输入 `:end` 结束：

```bash
./cipher_vault encrypt -f qr -o recovery_backup.html
```

从文件生成备份页时，省略 `-o` 会在输入文件名后追加 `.html`，例如 `recovery.txt.html`。

用浏览器离线打开 `recovery_backup.html`，预览并打印全部页面。二维码里是无分组的 Base32 密文，下方保留完整密文，默认每 5 个字符一组，方便手抄。生成和打开备份页都无需联网。

1. 用手机离线扫码，复制完整密文。扫码失败时，可以手抄二维码下方的文字。
2. 运行 `./cipher_vault decrypt`，粘贴密文，换行后单独输入 `:end`，再输入主密码。

单个二维码最多容纳 2119 字节的二进制密文。超限时请分开加密，或改用 `-f base32`。打印后请实际扫码恢复一次，核对内容。

## 备份前请注意

- 使用独立的长主密码，与纸质密文分开保管。输入和恢复原文时注意避开录屏和终端日志。
- 请保留一份加密时使用的程序，方便日后离线恢复。
- 项目尚未经过独立安全审查。请实际恢复并核对内容，保留另一份可靠备份。
