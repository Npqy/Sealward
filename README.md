# Sealward —— AI编写的文件加密程序

DeepSeek + Codex用 Python 编写的文件加密工具：`scrypt` 派生密钥 + AES-256-GCM 分块认证加密，适合加密文档、照片、压缩包等任意文件。提供 PyQt5 图形界面和命令行两种用法。

> 兼容性说明：为继续读取已有加密文件，Sealward 保留 `.pmx` 后缀、版本 1 文件头中的 `PMXCRYPT` 魔数以及旧 `PMXCRYPT_*` 环境变量。新配置应使用 `SEALWARD_*`。

## 特性

- **强加密**：AES-256-GCM，每个文件使用独立的 16 字节随机盐和 8 字节随机 nonce 前缀
- **抗篡改**：每个 1 MiB 分块都带 GCM 认证标签；文件头、分块序号、是否为最后一块都参与 AAD，改动任意一个字节都会解密失败
- **抗截断**：最后一块有特殊标记，截断文件无法通过校验
- **大文件友好**：流式分块加解密，不会把整个文件读入内存；实际峰值通常为几 MiB
- **批量处理**：支持多个文件、目录递归；递归输出保留相对目录结构
- **安全落盘**：先写临时文件再原子提交，失败不会留下半成品；即使检查后、提交前有其他进程创建同名文件，也不会意外覆盖
- **密码输入**：交互式隐藏输入 / 环境变量 / 密码文件；加密密码至少 8 个字符
- **原始文件名**：保存在加密文件头中，解密时自动恢复；文件名做了路径、控制字符和双向文本安全处理
- **权限安全**：临时文件和输出文件以 0600 权限创建，避免同机其他用户读取
- **图形界面**：PyQt5 界面，支持拖拽、批量处理、进度显示与中途取消
- **可取消**：处理大文件时可以随时中断，临时文件会自动清理；密钥派生阶段会单独提示状态

## 文件说明

| 文件 | 说明 |
| --- | --- |
| `sealward_gui.py` | PyQt5 图形界面 |
| `sealward.py` | 核心加解密逻辑与命令行入口 |
| `test_sealward.py` | 核心功能单元测试 |
| `test_gui.py` | GUI offscreen 冒烟测试 |
| `run_gui.sh` | 启动图形界面（使用项目本地虚拟环境） |
| `run.sh` | 命令行入口（使用项目本地虚拟环境） |
| `requirements.txt` | 命令行依赖（`cryptography`、`tqdm`） |
| `requirements-gui.txt` | GUI 额外依赖（PyQt5） |
| `pyproject.toml` | 安装元数据、命令入口和静态检查配置 |

## 环境

需要 Python 3.10 或更高版本。建议在项目根目录创建本地虚拟环境：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

# 如需图形界面
python -m pip install -r requirements-gui.txt
```

`run.sh` 和 `run_gui.sh` 会直接使用 `.venv` 中的 Python，无需事先激活虚拟环境。若不想使用默认位置，可以通过 `SEALWARD_PYTHON` 指定解释器路径；旧 `PMXCRYPT_PYTHON` 仍作为兼容回退。

## 快速开始

进入项目目录后：

```bash
# 图形界面
./run_gui.sh

# 命令行
./run.sh encrypt 文档.pdf
./run.sh decrypt 文档.pdf.pmx

# 也可以手动激活虚拟环境
source .venv/bin/activate
python sealward_gui.py
python sealward.py encrypt 文档.pdf
```

加密后会生成 `文档.pdf.pmx`，原文件默认保留。解密时按文件头中记录的原始文件名恢复。

## 图形界面

启动方式：`./run_gui.sh`（需要图形桌面环境；无桌面的服务器请使用命令行）。

使用流程：

1. 顶部选择「加密文件」或「解密文件」。
2. 添加文件：点击「添加文件…」「添加文件夹…」，或直接把文件/文件夹拖进列表。文件夹扫描在后台线程执行；加密时跳过 `.pmx`，解密时只收集 `.pmx`。切换模式会自动移除不匹配的文件。
3. 输入密码；加密时需要再输入一次确认。
4. 可选：设置输出目录（留空则输出到源文件旁边）、勾选覆盖或删除源文件。
5. 点击「开始加密 / 开始解密」。

界面支持：

- 文件列表拖拽、多选移除、清空
- 实时进度条与逐文件日志
- 「显示」密码
- 处理过程中点击「取消」可安全中断；密钥派生期间会在状态栏提示
- 启用覆盖或删除源文件时会先显示危险操作确认
- 快捷键：`Ctrl+O` 添加文件、`Ctrl+Shift+O` 添加文件夹、`Ctrl+Enter` 开始、`Delete` 移除选中

## 命令行用法

```text
sealward encrypt FILE [FILE ...] [选项]
sealward decrypt FILE [FILE ...] [选项]
sealward info FILE
```

`encrypt/e`、`decrypt/d`、`info/i` 分别是命令别名。

### 常用示例

```bash
# 加密单个文件
./run.sh encrypt 照片.jpg

# 解密到指定文件名
./run.sh decrypt 照片.jpg.pmx -o 恢复的照片.jpg

# 递归加密整个目录，输出到另一个目录
./run.sh encrypt -r ./资料 -o ./资料加密

# 递归解密整个目录
./run.sh decrypt -r ./资料加密 -o ./资料解密

# 覆盖已存在的输出文件
./run.sh decrypt 照片.jpg.pmx -o 恢复的照片.jpg --force

# 加密成功后删除源文件（谨慎使用）
./run.sh encrypt 敏感文件.txt --remove

# 查看加密文件信息（不需要密码）
./run.sh info 照片.jpg.pmx
```

### 选项

| 选项 | 说明 |
| --- | --- |
| `-o, --output PATH` | 输出文件或输出目录；处理多个文件时必须是目录 |
| `-r, --recursive` | 递归处理目录中的文件（加密时跳过 `.pmx`，解密时只处理 `.pmx`） |
| `-f, --force` | 覆盖已存在的输出文件 |
| `--remove` | 成功处理后删除源文件 |
| `--password-env NAME` | 从环境变量 `NAME` 读取密码 |
| `--password-file PATH` | 从文件第一行读取密码 |
| `--version` | 显示版本 |

密码优先级：`--password-env` → `--password-file` → 环境变量 `SEALWARD_PASSWORD` → 旧 `PMXCRYPT_PASSWORD` → 交互输入（加密时要求输入两次）。

`-o` 的语义：

- 单文件且未使用 `-r` 时，不存在的路径按输出文件处理；已存在的目录仍按输出目录处理。
- 使用 `-r`、输入包含目录或一次处理多个文件时，`-o` 必须按输出目录处理，即使目录中只有一个文件。
- 递归处理保留源目录内的相对路径，例如 `a/same.txt` 和 `b/same.txt` 会输出为 `输出/a/same.txt.pmx` 和 `输出/b/same.txt.pmx`。
- 程序会在开始处理前预计算全部目标路径。目标重名、已有文件冲突或路径别名错误会直接中止，避免只处理一部分。
- 位于输入目录内部的输出目录会从扫描中排除。

CLI 批量处理时，单个文件失败不会阻止后续文件继续处理；结束时会汇总成功和失败数量，并在存在失败时返回 `1`。

加密密码至少 **8 个字符**（该限制只用于新建加密文件；已有文件即使使用更短密码仍可正常解密）。

> 注意：环境变量和命令行方式会出现在进程环境或 shell 历史中，自动化场景建议使用 `--password-file` 并限制文件权限（`chmod 600`）。
>
> 密码文件只读取第一行且长度上限为 64 KiB；POSIX 系统上若权限允许其他用户读取，程序会在 stderr 给出警告。

## 加密文件格式（版本 1）

文件头（固定 52 字节 + 文件名）：

| 字段 | 长度 | 说明 |
| --- | --- | --- |
| magic | 8 | `PMXCRYPT` |
| version | 1 | 当前为 `1` |
| flags | 1 | 保留，当前为 `0` |
| chunk_size | 4 | 分块大小（大端，默认 1 MiB） |
| scrypt n / r / p | 4×3 | 密钥派生参数 |
| salt | 16 | 随机盐 |
| nonce_prefix | 8 | 每个文件随机生成 |
| name_len | 2 | 原始文件名长度（UTF-8 字节数） |
| name | 变长 | 原始文件名 |

文件头之后是若干密文分块，每块为 `密文 + 16 字节 GCM 标签`。每块的 nonce 为 `nonce_prefix + 4 字节分块序号`，AAD 为 `"PMXC" + SHA-256(文件头) + 分块序号 + 是否最后一块`。

## 安全说明

- 安全问题请通过 `SECURITY.md` 描述的私密渠道报告，不要在公开 Issue 中披露可直接利用的细节。
- 密码丢失后**无法恢复**文件，请务必妥善保管密码。
- 加密文件头会暴露原始文件名和大致文件大小；如需隐藏文件名，请先重命名文件或在加密后自行改名。
- 查看 `.pmx` 信息时会转义文件名中的控制字符；解密恢复文件名时会把控制字符、双向文本控制符、Windows 非法字符和保留设备名替换或加前缀，并把恢复名限制在 240 个 UTF-8 字节以内，防止终端注入、跨平台失败和文件名欺骗。
- 输出文件和临时文件默认使用 `0600` 权限（仅当前用户可读写）；如需共享可自行 `chmod`。
- 完整性校验在替换目标文件之前完成：密码错误、文件被篡改或在分块边界被截断时，不会生成或覆盖输出文件。
- 未设置 `--force` 时，POSIX 系统优先使用原子硬链接实现“不覆盖”提交；文件系统不支持硬链接时会退到 `O_EXCL` 排他复制。后者不会覆盖已有文件，但复制期间崩溃可能留下不完整的目标文件。
- 文件头中未知的保留标志和过高的 scrypt 参数会被拒绝；本机密钥派生失败也会转换成普通错误，不输出 traceback。
- 程序不会擦除磁盘上的残留数据；对高敏感场景，删除源文件后仍建议使用全盘加密。
- `--remove` 会直接删除源文件，建议先小范围试用。
- 使用 `--remove` 时，如果源文件在处理期间被修改或路径被替换，程序会保留源文件并放弃提交输出，避免误删新内容或留下混合数据。
- 解密不可信 `.pmx` 并启用 `--force` 时，恢复出的文件名可能替换同目录中的现有文件（包括点文件）。只对可信文件启用覆盖；GUI 会在开始前二次确认。
- 对符号链接源文件使用 `--remove` 时，删除的是链接本身，链接指向的目标文件会保留。
- 恢复文件统一使用 `0600` 权限和当前时间；不会保留原文件的权限、mtime 或空目录。
- Windows 上 `0600` 不等同于 POSIX 文件权限；程序仍会执行文件名清理，但权限隔离能力取决于 Windows ACL。
- 文件名必须是有效 UTF-8；Linux 上包含任意非 UTF-8 字节的文件需要先重命名。
- 本项目适合个人文件保护，未做侧信道防护；生产环境请优先使用成熟的工具（如 age、GnuPG、VeraCrypt）。

## 测试

```bash
source .venv/bin/activate
python -m unittest -v
```

无桌面环境运行 GUI 测试时可使用：

```bash
QT_QPA_PLATFORM=offscreen python -m unittest -v test_gui
```

## 依赖漏洞扫描

`pip-audit` 是开发期审计工具，不属于程序运行依赖：

```bash
source .venv/bin/activate
python -m pip install pip-audit

# 扫描当前虚拟环境中实际安装的包
python -m pip_audit --local --progress-spinner off

# 解析并扫描 requirements.txt
python -m pip_audit -r requirements.txt --progress-spinner off
```

## 参与贡献

开发环境、测试要求和提交方式见 `CONTRIBUTING.md`。安全漏洞请遵循 `SECURITY.md`，不要提交公开 Issue。

## 开源协议

本项目使用 [MIT License](LICENSE)。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功 |
| `1` | 参数/密码/文件错误，或文件损坏 |
| `2` | 命令行参数解析错误 |
| `130` | 用户按 Ctrl+C 取消 |

另请留意：`info` 输出的「密文总大小」不包含文件头；「文件总大小」才是整个 `.pmx` 文件的大小。

要注意这个项目我是没有写过一行代码的，全由deepseek发挥
