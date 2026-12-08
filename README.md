# mysafe

极简 FUSE 加密保险箱：`SAFE` 只存密文，`MOUNT` 里访问明文。

## 安装

需要 Python 3.10+，以及系统 libfuse3（包名通常为 `fuse3`）或 libfuse2（`fuse`）。

```sh
pip install "git+https://github.com/Timeree/my-safe.git"
```

系统 Python 受 PEP 668 管理时，安装/更新需要 `--break-system-packages`，或改用 pipx/venv：

```sh
pipx install "git+https://github.com/Timeree/my-safe.git"
```

旧版 `mys` 请先卸载：

```sh
pip uninstall mys
```

## 使用

```sh
mysafe open SAFE [-m MOUNT] [-p PASSWORD]
mysafe ls
mysafe close MOUNT
mysafe update
mysafe --version
```

| 命令/参数 | 说明 |
| --- | --- |
| `open SAFE` | 挂载保险箱；`SAFE` 不存在时自动创建；退出后自动删除空的挂载目录 |
| `-m, --mount` | 挂载点，默认 `${SAFE}_mount`；已存在时按下方规则处理 |
| `-p, --password` | 密码，默认 `default` |
| `ls, list` | 列出当前 `mysafe` 挂载点 |
| `close MOUNT` | 卸载指定 `mysafe` 挂载点，并删除空挂载目录 |
| `update` | 从 GitHub `main` 分支强制重装最新版 `mysafe`，不重装依赖；系统 Python 会自动加 `--break-system-packages`，需要网络；权限不足时用 `sudo` |

```sh
mysafe open ~/vault
mysafe open ~/vault -m ~/vault_mount -p secret
mysafe ls
mysafe close ~/vault_mount
mysafe update
```

系统 Python 受 PEP 668 管理时，`update` 会自动追加 `--break-system-packages`；也可显式指定：

```sh
mysafe update --break-system-packages
```

`-m` 已存在时：

- 已是 `mysafe` 挂载：先卸载，再重新挂载
- 普通空目录：复用
- 非空目录、普通文件或其他文件系统挂载：失败

挂载正常结束、`Ctrl+C` 或 `mysafe close` 后，会自动删除空的挂载目录，只保留 `SAFE` 密文；如果目录非空则保留并提示。

`mysafe` 前台运行，`Ctrl+C` 退出。也可用 `mysafe close MOUNT` 安全卸载（只接受 `mysafe` 自己的挂载点）：

```sh
mysafe close MOUNT
# 或
fusermount3 -u MOUNT   # libfuse3
fusermount -u MOUNT    # libfuse2
```

帮助菜单在终端中自动彩色；`NO_COLOR=1` 关闭，`FORCE_COLOR=1` 强制开启。

## 加密格式

- 文件名：`base62(AES-256-SIV(UTF-8 名称))`，末尾用 `_` 补齐到 4 的倍数。base62 字母表为 `0-9A-Za-z`，整数编码前加 `0x01` 保留前导零。
- 文件内容：`nonce(12) || AES-256-GCM(明文) || tag(16)`。
- 密钥：`scrypt(password, salt=b"mys-v1", n=2^14, r=8, p=1, len=32)`，再用 HKDF-SHA256 分离文件名与内容密钥。
- 挂载前递归扫描全部名称；解密失败、名称非法、编码非规范、同目录重名或密文短于 28 字节都会拒绝挂载。

格式常量保持 `mys-v1` 不变，旧保险箱仍可直接打开。

## 安全与限制

- 默认密码 `default` 仅用于试用。固定盐意味着弱密码可被离线爆破；相同密码的不同 `SAFE` 会得到相同密钥和确定性文件名。
- 文件名确定性加密会泄露同名关系与目录结构；文件内容使用随机 nonce，相同内容每次密文不同。
- 只支持普通文件和目录；不支持符号链接、硬链接、设备文件和 xattr。
- 运行时会拒绝符号链接和非普通文件，避免越界访问。
- `ls/list` 和 `close` 通过 `/proc/self/mounts` 识别挂载点，主要面向 Linux。
- 文件写入使用同目录临时文件 + 原子替换；异常中断可能留下加密的 `.mysafe-tmp-*` 隐藏文件，可手动删除。
- 同一 `SAFE` 不要同时挂载多个实例；当前没有跨进程写锁，可能互相覆盖。
- 文件名加密后必须不超过 255 字节（UTF-8 明文约 170 字节），超长返回 `ENAMETOOLONG`。
- 文件内容整体读入内存后加解密，单文件上限 1 GiB，超限写入返回 `EFBIG`。

## 开发

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
pytest
```
