# mys

极简的 FUSE 加密保险箱：`safe` 里只存放密文，挂载出的 `mount` 里访问明文。

## 安装

需要 Python 3.10+，以及系统的 libfuse3（包名通常为 `fuse3`）或 libfuse2（`fuse`）。

```sh
pip install "git+https://github.com/Timeree/my-safe.git"
```

## 使用

```sh
mys open ~/vault
# 等价于
mys open ~/vault -m ~/vault_mount -p default

mys update
```

```sh
mys open SAFE [-m MOUNT] [-p PASSWORD]
mys update
```

- `open SAFE`：挂载保险箱。
- `SAFE`：保险箱目录；不存在时自动创建。
- `-m, --mount`：挂载点，默认 `${SAFE}_mount`；不存在时自动创建。
- `-p, --password`：密码，默认 `default`。
- `update`：从 GitHub 的 `main` 分支强制重装最新版本；系统级安装可能需要 `sudo`。

挂载后对 `MOUNT` 的读写会自动加解密并落盘到 `SAFE`。卸载：

```sh
fusermount3 -u MOUNT   # libfuse3
fusermount -u MOUNT    # libfuse2
```

`mys` 前台运行，`Ctrl+C` 退出。

## 格式

- 文件名：`base62(AES-256-SIV(UTF-8 名称))`，末尾用 `_` 补齐到 4 的倍数。base62 字母表为 `0-9A-Za-z`，整数编码前加 `0x01` 以保留前导零。
- 文件内容：`nonce(12) || AES-256-GCM(明文) || tag(16)`。
- 密钥：`scrypt(password, salt=b"mys-v1", n=2^14, r=8, p=1, len=32)`，再用 HKDF-SHA256 分离文件名密钥与内容密钥。
- 启动时递归扫描 `SAFE` 的全部名称，逐个解密并要求：
  - 结果是合法 UTF-8 文件名；
  - 重新加密后与磁盘名称完全一致；
  - 同一目录内无重复明文名。
  任意一项失败则拒绝挂载。

## 限制与安全

- 只支持普通文件和目录；不支持符号链接、硬链接、设备文件、xattr。
- 文件名是确定性加密：相同名称得到相同密文，会泄露同名关系和目录结构。
- 文件内容随机 nonce 加密，同一内容每次写入密文不同。
- 为了无元数据自包含，KDF 使用固定盐，因此弱密码可被离线字典攻击；相同密码的不同 `SAFE` 会得到相同密钥与确定性文件名。默认密码 `default` 仅用于试用。
- `-p` 会出现在进程列表中，敏感场景请自行评估。
- 空 `SAFE` 无法校验密码；密码错误通常会在扫描名称时失败。
- 文件名 UTF-8 明文需保证加密后不超过 255 字节（约 170 字节），超长名称返回 `ENAMETOOLONG`。
- 文件内容整体读入内存后加解密，不适合超大文件。

## 开发

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
pytest
```
