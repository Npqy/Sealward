#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pmxcrypt —— 基于 scrypt + AES-256-GCM 的文件加密工具。

特性
----
* 密钥派生：scrypt（每个文件独立随机盐）
* 加密算法：AES-256-GCM，分块认证加密，可处理大文件
* 完整性：每个分块都带认证标签，文件头参与 AAD，篡改/截断会被发现
* 支持单文件、多文件、目录递归、覆盖保护、加密后删除源文件
* 加密文件后缀为 .pmx，原始文件名保存在加密文件头中

用法示例
--------
    python pmxcrypt.py encrypt 文档.pdf
    python pmxcrypt.py decrypt 文档.pdf.pmx
    python pmxcrypt.py encrypt -r ./资料 -o ./备份
    python pmxcrypt.py info 文档.pdf.pmx
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import secrets
import stat
import struct
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

try:  # 进度条是可选的
    from tqdm import tqdm
except ImportError:  # pragma: no cover
    tqdm = None

__version__ = "1.2.2"

ProgressCallback = Callable[[int, int], None]

# ---------------------------------------------------------------------------
# 文件格式常量
# ---------------------------------------------------------------------------
MAGIC = b"PMXCRYPT"
VERSION = 1
SUFFIX = ".pmx"

CHUNK_SIZE = 1 << 20          # 1 MiB
SALT_SIZE = 16
NONCE_PREFIX_SIZE = 8
TAG_SIZE = 16
KEY_SIZE = 32
MIN_PASSWORD_LENGTH = 8      # 仅用于新建加密文件，解密不受限制

SCRYPT_N = 1 << 15            # 32768
SCRYPT_R = 8
SCRYPT_P = 1

MIN_CHUNK = 1 << 12
MAX_CHUNK = 1 << 26
MAX_NAME = 4096
MAX_SCRYPT_COST = 1 << 20     # 128 * n * r 的上限（约 128 MiB 内存）
MAX_SCRYPT_WORK = 1 << 20     # n * r * p 的上限，避免恶意文件头造成长时间计算
MAX_PASSWORD_FILE_LINE = 64 * 1024

# magic, 版本, 标志, 分块大小, n, r, p, 盐, nonce 前缀, 文件名长度
HEADER_STRUCT = struct.Struct(">8sBBIIII16s8sH")


class PmxError(Exception):
    """可以直接展示给用户的错误。"""


# ---------------------------------------------------------------------------
# 头部
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class HeaderInfo:
    version: int
    flags: int
    chunk_size: int
    n: int
    r: int
    p: int
    salt: bytes
    nonce_prefix: bytes
    name: str
    raw: bytes


def _valid_params(chunk_size: int, n: int, r: int, p: int) -> bool:
    if not (MIN_CHUNK <= chunk_size <= MAX_CHUNK):
        return False
    if n < 1024 or n > (1 << 20) or (n & (n - 1)) != 0:
        return False
    if not (1 <= r <= 32) or not (1 <= p <= 16):
        return False
    if n * r > MAX_SCRYPT_COST:
        return False
    if n * r * p > MAX_SCRYPT_WORK:
        return False
    return True


def _read_header(fp: BinaryIO) -> HeaderInfo:
    raw = fp.read(HEADER_STRUCT.size)
    if len(raw) != HEADER_STRUCT.size:
        raise PmxError("文件太小，不是有效的 .pmx 加密文件")

    (
        magic,
        version,
        flags,
        chunk_size,
        n,
        r,
        p,
        salt,
        prefix,
        name_len,
    ) = HEADER_STRUCT.unpack(raw)

    if magic != MAGIC:
        raise PmxError("不是有效的 .pmx 加密文件（文件头不匹配）")
    if version != VERSION:
        raise PmxError(f"不支持的文件格式版本：{version}")
    if flags != 0:
        raise PmxError(f"不支持的文件格式标志：{flags}")
    if not _valid_params(chunk_size, n, r, p):
        raise PmxError("文件头参数异常，文件可能已损坏")
    if name_len > MAX_NAME:
        raise PmxError("文件头中的文件名过长，文件可能已损坏")

    name_bytes = fp.read(name_len)
    if len(name_bytes) != name_len:
        raise PmxError("文件头不完整，文件可能被截断")
    raw += name_bytes
    try:
        name = name_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PmxError("文件头中的文件名不是有效的 UTF-8") from exc

    return HeaderInfo(
        version=version,
        flags=flags,
        chunk_size=chunk_size,
        n=n,
        r=r,
        p=p,
        salt=salt,
        nonce_prefix=prefix,
        name=name,
        raw=raw,
    )


def _build_header(name: str, salt: bytes, prefix: bytes) -> bytes:
    name_bytes = name.encode("utf-8")
    if len(name_bytes) > MAX_NAME:
        raise PmxError("文件名太长，无法写入加密文件头")
    return HEADER_STRUCT.pack(
        MAGIC,
        VERSION,
        0,
        CHUNK_SIZE,
        SCRYPT_N,
        SCRYPT_R,
        SCRYPT_P,
        salt,
        prefix,
        len(name_bytes),
    ) + name_bytes


# ---------------------------------------------------------------------------
# 加密原语
# ---------------------------------------------------------------------------
def _derive_key(password: bytes, salt: bytes, n: int = SCRYPT_N,
                r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    return Scrypt(salt=salt, length=KEY_SIZE, n=n, r=r, p=p).derive(password)


def _nonce(prefix: bytes, index: int) -> bytes:
    if index > 0xFFFFFFFF:
        raise PmxError("文件过大，分块序号溢出")
    return prefix + struct.pack(">I", index)


def _aad(index: int, final: bool, header_digest: bytes) -> bytes:
    return b"PMXC" + header_digest + struct.pack(">QB", index, 1 if final else 0)


# ---------------------------------------------------------------------------
# 进度显示
# ---------------------------------------------------------------------------
class _SimpleProgress:
    """没有安装 tqdm 时的简易进度显示。"""

    def __init__(self, total: int, desc: str):
        self.total = max(total, 0)
        self.desc = desc
        self.done = 0
        self._last = -1.0

    def __enter__(self) -> "_SimpleProgress":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def update(self, n: int) -> None:
        self.done += n
        now = time.monotonic()
        pct = (self.done * 100.0 / self.total) if self.total else 100.0
        if now - self._last >= 0.5 or self.done >= self.total:
            self._last = now
            sys.stderr.write(
                f"\r{self.desc}: {pct:5.1f}%  "
                f"{format_size(self.done)} / {format_size(self.total)}"
            )
            sys.stderr.flush()

    def close(self) -> None:
        if self.total:
            sys.stderr.write("\n")
            sys.stderr.flush()


class _CallbackProgress:
    """把进度通过回调抛出，供 GUI 等调用方使用。"""

    def __init__(self, total: int, callback: ProgressCallback):
        self.total = max(total, 0)
        self.callback = callback
        self.done = 0

    def __enter__(self) -> "_CallbackProgress":
        self.callback(0, self.total)
        return self

    def __exit__(self, *exc_info) -> None:
        pass

    def update(self, n: int) -> None:
        self.done += n
        self.callback(self.done, self.total)


@contextmanager
def _progress_for(total: int, desc: str,
                  on_progress: ProgressCallback | None) -> Iterator[object]:
    if on_progress is not None:
        with _CallbackProgress(total, on_progress) as bar:
            yield bar
    else:
        with progress(total, desc) as bar:
            yield bar


@contextmanager
def progress(total: int, desc: str) -> Iterator[object]:
    if tqdm is not None:
        bar = tqdm(
            total=total,
            desc=desc,
            unit="B",
            unit_scale=True,
            unit_divisor=1024,
            leave=False,
            disable=None,
        )
        try:
            yield bar
        finally:
            bar.close()
    else:
        with _SimpleProgress(total, desc) as bar:
            yield bar


def format_size(n: float) -> str:
    units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
    value = float(n)
    for unit in units:
        if abs(value) < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{value:.0f} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} PiB"


_BIDI_CONTROLS = frozenset(
    list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A))
    + [0x061C, 0x200E, 0x200F]
)


def _is_unsafe_name_char(char: str) -> bool:
    codepoint = ord(char)
    return (
        codepoint < 0x20
        or 0x7F <= codepoint <= 0x9F
        or codepoint in (0x2028, 0x2029)
        or codepoint in _BIDI_CONTROLS
    )


def display_text(value: object, *, keep_newlines: bool = False) -> str:
    """转义终端/HTML 展示中的控制字符，避免文件名污染输出。"""
    text = str(value)
    result: list[str] = []
    for char in text:
        codepoint = ord(char)
        if char == "\n" and keep_newlines:
            result.append(char)
        elif char == "\n":
            result.append("\\n")
        elif char == "\r":
            result.append("\\r")
        elif char == "\t":
            result.append("\\t")
        elif _is_unsafe_name_char(char):
            result.append(
                f"\\x{codepoint:02x}"
                if codepoint <= 0xFF
                else f"\\u{codepoint:04x}"
            )
        else:
            result.append(char)
    return "".join(result)


# ---------------------------------------------------------------------------
# 输出路径与原子写入
# ---------------------------------------------------------------------------
def _check_output(dst: Path, src: Path, force: bool) -> None:
    if os.path.abspath(dst) == os.path.abspath(src):
        raise PmxError("输出文件不能与输入文件相同")
    if dst.exists():
        try:
            same_file = os.path.samefile(dst, src)
        except OSError:
            same_file = False
        if same_file:
            raise PmxError("输出文件不能是输入文件的链接或别名")
        if not dst.is_file():
            raise PmxError(f"输出路径已存在且不是普通文件：{dst}")
        if not force:
            raise PmxError(
                f"输出文件已存在：{dst}（如需覆盖请使用 --force 或勾选覆盖选项）"
            )


def _install_temp(tmp: Path, dst: Path, overwrite: bool) -> None:
    """把已写完的临时文件安装到目标路径。

    force=False 时不能用 os.replace()，因为检查目标是否存在与替换之间
    存在竞态，会意外覆盖刚创建的现有文件。POSIX 下使用原子硬链接提交；
    Windows 的 os.rename() 本身就不会覆盖现有目标。
    """
    if overwrite:
        os.replace(tmp, dst)
        return

    if os.name == "nt":
        try:
            os.rename(tmp, dst)
        except FileExistsError as exc:
            raise PmxError(f"输出文件已存在：{dst}") from exc
        return

    try:
        os.link(tmp, dst)
    except FileExistsError as exc:
        raise PmxError(f"输出文件已存在：{dst}") from exc
    except OSError as exc:
        raise PmxError(
            f"无法安全地创建输出文件（文件系统不支持原子不覆盖写入）：{exc}"
        ) from exc
    tmp.unlink()


@contextmanager
def _atomic_writer(dst: Path, *, overwrite: bool) -> Iterator[BinaryIO]:
    """先写临时文件，成功后再原子替换，避免留下半成品。

    临时文件以 0600 权限创建，避免解密过程中明文被同机其他用户读取；
    最终文件也保持 0600。
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        fp = os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    try:
        yield fp
        fp.flush()
        os.fsync(fp.fileno())
        fp.close()
        _install_temp(tmp, dst, overwrite)
    except BaseException:
        if not fp.closed:
            fp.close()
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


def _encrypt_dst(src: Path, out: Path | None) -> Path:
    default = src.name + SUFFIX
    if out is None:
        return src.parent / default
    if out.exists() and out.is_dir():
        return out / default
    return out


def _safe_name(name: str, src: Path) -> str:
    # 只取 basename，防止恶意文件头把文件写到其他目录；同时替换终端控制
    # 字符和双向文本控制符，避免自动恢复出带有欺骗性的文件名。
    base = Path(name.replace("\\", "/")).name
    base = "".join("_" if _is_unsafe_name_char(char) else char for char in base)
    if base in ("", ".", ".."):
        if src.name.endswith(SUFFIX):
            base = src.name[: -len(SUFFIX)]
        if base in ("", ".", ".."):
            base = src.name + ".dec"
    return base


def _decrypt_dst(src: Path, out: Path | None, name: str) -> Path:
    if out is None:
        return src.parent / name
    if out.exists() and out.is_dir():
        return out / name
    return out


def _source_version(file_stat: os.stat_result) -> tuple[int, int, int, int]:
    return (
        file_stat.st_dev,
        file_stat.st_ino,
        file_stat.st_size,
        file_stat.st_mtime_ns,
    )


def _remove_source_after_processing(
    src: Path,
    before: os.stat_result,
    after: os.stat_result,
    action: str,
) -> None:
    expected = _source_version(after)
    if _source_version(before) != expected:
        raise PmxError(f"{action}期间源文件发生变化，为安全起见已保留源文件")
    try:
        current = src.stat()
    except OSError as exc:
        raise PmxError(f"{action}完成，但检查源文件失败，已保留源文件：{exc}") from exc
    if _source_version(current) != expected:
        raise PmxError(f"{action}期间源文件路径被替换，为安全起见已保留源文件")
    try:
        src.unlink()
    except OSError as exc:
        raise PmxError(f"{action}完成，但删除源文件失败：{exc}") from exc


# ---------------------------------------------------------------------------
# 加密 / 解密
# ---------------------------------------------------------------------------
def encrypt_file(src: Path, out: Path | None, password: bytes, *,
                 force: bool = False, remove: bool = False,
                 on_progress: ProgressCallback | None = None,
                 cancel: threading.Event | None = None) -> Path:
    if not src.is_file():
        raise PmxError(f"不是有效的文件：{src}")

    password_length = len(password.decode("utf-8", errors="replace"))
    if password_length < MIN_PASSWORD_LENGTH:
        raise PmxError(f"加密密码至少需要 {MIN_PASSWORD_LENGTH} 个字符")

    if cancel is not None and cancel.is_set():
        raise PmxError("操作已取消")

    dst = _encrypt_dst(src, out)
    _check_output(dst, src, force)

    salt = secrets.token_bytes(SALT_SIZE)
    prefix = secrets.token_bytes(NONCE_PREFIX_SIZE)
    header = _build_header(src.name, salt, prefix)
    header_digest = hashlib.sha256(header).digest()

    key = _derive_key(password, salt)
    aesgcm = AESGCM(key)

    total = src.stat().st_size
    index = 0
    source_before: os.stat_result | None = None
    source_after: os.stat_result | None = None
    with _atomic_writer(dst, overwrite=force) as fout:
        fout.write(header)
        with open(src, "rb") as fin, _progress_for(
            total, f"加密 {display_text(src.name)}", on_progress
        ) as bar:
            source_before = os.fstat(fin.fileno())
            current = fin.read(CHUNK_SIZE)
            while current:
                if cancel is not None and cancel.is_set():
                    raise PmxError("操作已取消")
                following = fin.read(CHUNK_SIZE)
                final = not following
                ciphertext = aesgcm.encrypt(
                    _nonce(prefix, index),
                    current,
                    _aad(index, final, header_digest),
                )
                fout.write(ciphertext)
                bar.update(len(current))
                index += 1
                current = following

            if index == 0:  # 空文件也要写一个结束分块，便于校验
                fout.write(
                    aesgcm.encrypt(
                        _nonce(prefix, 0), b"", _aad(0, True, header_digest)
                    )
                )
            source_after = os.fstat(fin.fileno())

    if remove and source_before is not None and source_after is not None:
        _remove_source_after_processing(src, source_before, source_after, "加密")
    return dst


def decrypt_file(src: Path, out: Path | None, password: bytes, *,
                 force: bool = False, remove: bool = False,
                 on_progress: ProgressCallback | None = None,
                 cancel: threading.Event | None = None) -> Path:
    if not src.is_file():
        raise PmxError(f"不是有效的文件：{src}")

    if cancel is not None and cancel.is_set():
        raise PmxError("操作已取消")

    source_before: os.stat_result | None = None
    source_after: os.stat_result | None = None
    with open(src, "rb") as fin:
        source_before = os.fstat(fin.fileno())
        header = _read_header(fin)

        name = _safe_name(header.name, src)
        dst = _decrypt_dst(src, out, name)
        _check_output(dst, src, force)

        key = _derive_key(password, header.salt, header.n, header.r, header.p)
        aesgcm = AESGCM(key)
        header_digest = hashlib.sha256(header.raw).digest()

        total = max(0, src.stat().st_size - len(header.raw))
        index = 0
        got_final = False

        with _atomic_writer(dst, overwrite=force) as fout:
            with _progress_for(
                total, f"解密 {display_text(src.name)}", on_progress
            ) as bar:
                while True:
                    if cancel is not None and cancel.is_set():
                        raise PmxError("操作已取消")
                    buf = fin.read(header.chunk_size + TAG_SIZE)
                    if not buf:
                        break
                    if len(buf) < TAG_SIZE:
                        raise PmxError("加密文件不完整或已损坏")

                    plaintext = None
                    is_final = False
                    for candidate in (False, True):
                        try:
                            plaintext = aesgcm.decrypt(
                                _nonce(header.nonce_prefix, index),
                                buf,
                                _aad(index, candidate, header_digest),
                            )
                        except InvalidTag:
                            continue
                        is_final = candidate
                        break

                    if plaintext is None:
                        raise PmxError("密码错误，或文件已损坏/被篡改")

                    fout.write(plaintext)
                    bar.update(len(plaintext))
                    index += 1

                    if is_final:
                        if fin.read(1):
                            raise PmxError("最终分块之后仍有数据，文件可能被拼接")
                        got_final = True
                        break

            # 必须在原子替换之前完成完整性检查：否则校验失败时
            # 目标文件已经被替换成不完整的明文。
            if index == 0:
                raise PmxError("加密文件中没有任何数据，文件可能已损坏")
            if not got_final:
                raise PmxError("加密文件不完整（缺少结束分块），可能被截断")
        source_after = os.fstat(fin.fileno())

    if remove and source_before is not None and source_after is not None:
        _remove_source_after_processing(src, source_before, source_after, "解密")
    return dst


# ---------------------------------------------------------------------------
# 命令行辅助
# ---------------------------------------------------------------------------
def collect_files(paths: list[str], mode: str, recursive: bool) -> list[Path]:
    files: list[Path] = []
    seen: set[str] = set()

    def add(path: Path) -> None:
        key = os.path.abspath(path)
        if key not in seen:
            seen.add(key)
            files.append(path)

    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            if not recursive:
                raise PmxError(f"{path} 是目录，处理目录请加 -r/--recursive")
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    candidate = Path(root) / name
                    if not candidate.is_file():
                        continue
                    if mode == "encrypt" and candidate.name.endswith(SUFFIX):
                        continue
                    if mode == "decrypt" and not candidate.name.endswith(SUFFIX):
                        continue
                    add(candidate)
        elif path.is_file():
            add(path)
        else:
            raise PmxError(f"找不到文件或目录：{path}")

    if not files:
        raise PmxError("没有找到需要处理的文件")
    return files


def prepare_output(args: argparse.Namespace, files: list[Path]) -> Path | None:
    if not args.output:
        return None
    out = Path(args.output).expanduser()
    if len(files) > 1:
        if out.exists() and not out.is_dir():
            raise PmxError(f"处理多个文件时，-o 必须是目录：{out}")
        out.mkdir(parents=True, exist_ok=True)
        return out
    if out.exists() and out.is_dir():
        return out
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def _require_password_length(value: str | bytes) -> None:
    text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
    if len(text) < MIN_PASSWORD_LENGTH:
        raise PmxError(f"加密密码至少需要 {MIN_PASSWORD_LENGTH} 个字符")


def _read_password_file(path_value: str) -> bytes:
    path = Path(path_value).expanduser()
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise PmxError(f"密码文件不是普通文件：{path}")
        if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            print(
                "警告：密码文件对其他用户可读，建议执行 "
                f"chmod 600 {display_text(path)}",
                file=sys.stderr,
            )
        with path.open("rb") as fp:
            line = fp.readline(MAX_PASSWORD_FILE_LINE + 1)
    except OSError as exc:
        raise PmxError(f"读取密码文件失败：{exc}") from exc

    if len(line) > MAX_PASSWORD_FILE_LINE:
        raise PmxError("密码文件的第一行过长")
    return line.rstrip(b"\r\n")


def read_password(args: argparse.Namespace, *, confirm: bool) -> bytes:
    if args.password_env:
        value = os.environ.get(args.password_env)
        if value is None:
            raise PmxError(f"环境变量 {args.password_env} 未设置")
        if not value:
            raise PmxError("密码不能为空")
        if confirm:
            _require_password_length(value)
        return value.encode("utf-8")

    if args.password_file:
        line = _read_password_file(args.password_file)
        if not line:
            raise PmxError("密码文件内容为空")
        if confirm:
            _require_password_length(line)
        return line

    env = os.environ.get("PMXCRYPT_PASSWORD")
    if env is not None:
        if not env:
            raise PmxError("密码不能为空")
        if confirm:
            _require_password_length(env)
        return env.encode("utf-8")

    if not sys.stdin.isatty():
        raise PmxError(
            "当前不是交互式终端，请使用 --password-env 或 --password-file 提供密码"
        )

    first = getpass.getpass("请输入密码：")
    if not first:
        raise PmxError("密码不能为空")
    if confirm:
        _require_password_length(first)
        second = getpass.getpass("请再次输入密码：")
        if first != second:
            raise PmxError("两次输入的密码不一致")
    return first.encode("utf-8")


def cmd_encrypt(args: argparse.Namespace) -> int:
    files = collect_files(args.files, "encrypt", args.recursive)
    out = prepare_output(args, files)
    password = read_password(args, confirm=True)

    for i, src in enumerate(files, 1):
        prefix = f"[{i}/{len(files)}] " if len(files) > 1 else ""
        print(f"{prefix}加密 {display_text(src)}", file=sys.stderr)
        dst = encrypt_file(
            src, out, password, force=args.force, remove=args.remove
        )
        print(f"{prefix}完成 -> {display_text(dst)}", file=sys.stderr)

    print(f"已加密 {len(files)} 个文件。")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    files = collect_files(args.files, "decrypt", args.recursive)
    out = prepare_output(args, files)
    password = read_password(args, confirm=False)

    for i, src in enumerate(files, 1):
        prefix = f"[{i}/{len(files)}] " if len(files) > 1 else ""
        print(f"{prefix}解密 {display_text(src)}", file=sys.stderr)
        dst = decrypt_file(
            src, out, password, force=args.force, remove=args.remove
        )
        print(f"{prefix}完成 -> {display_text(dst)}", file=sys.stderr)

    print(f"已解密 {len(files)} 个文件。")
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    path = Path(args.file).expanduser()
    if not path.is_file():
        raise PmxError(f"找不到文件：{path}")
    with open(path, "rb") as fp:
        header = _read_header(fp)
        fp.seek(0, os.SEEK_END)
        cipher_size = fp.tell()

    print(f"文件：        {display_text(path)}")
    print(f"格式版本：    {header.version}")
    print(f"原始文件名：  {display_text(header.name)}")
    print("加密算法：    AES-256-GCM（分块认证加密）")
    print(f"分块大小：    {format_size(header.chunk_size)}")
    print(f"密钥派生：    scrypt (n={header.n}, r={header.r}, p={header.p})")
    print(f"文件头大小：  {len(header.raw)} 字节")
    print(f"密文总大小：  {format_size(cipher_size)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pmxcrypt",
        description="pmxcrypt —— 基于 scrypt + AES-256-GCM 的文件加密工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  pmxcrypt encrypt 文档.pdf\n"
            "  pmxcrypt decrypt 文档.pdf.pmx\n"
            "  pmxcrypt encrypt -r ./资料 -o ./备份\n"
            "  pmxcrypt info 文档.pdf.pmx\n"
            "\n"
            "密码默认交互输入；也可使用环境变量 PMXCRYPT_PASSWORD，\n"
            "或 --password-env / --password-file 指定来源。"
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("files", nargs="+", metavar="FILE", help="文件或目录")
        sp.add_argument(
            "-o", "--output", metavar="PATH",
            help="输出文件或输出目录（多个文件时必须是目录）",
        )
        sp.add_argument(
            "-r", "--recursive", action="store_true",
            help="递归处理目录中的文件",
        )
        sp.add_argument(
            "-f", "--force", action="store_true", help="覆盖已存在的输出文件"
        )
        sp.add_argument(
            "--remove", action="store_true", help="成功后删除源文件"
        )
        sp.add_argument(
            "--password-env", metavar="NAME",
            help="从环境变量 NAME 读取密码",
        )
        sp.add_argument(
            "--password-file", metavar="PATH",
            help="从文件的第一行读取密码",
        )

    enc = sub.add_parser("encrypt", aliases=["e"], help="加密文件")
    add_common(enc)
    dec = sub.add_parser("decrypt", aliases=["d"], help="解密文件")
    add_common(dec)
    inf = sub.add_parser("info", aliases=["i"], help="查看加密文件信息")
    inf.add_argument("file", metavar="FILE", help=".pmx 加密文件")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command in ("encrypt", "e"):
            return cmd_encrypt(args)
        if args.command in ("decrypt", "d"):
            return cmd_decrypt(args)
        if args.command in ("info", "i"):
            return cmd_info(args)
        parser.error("未知命令")
        return 2
    except PmxError as exc:
        print(f"错误：{display_text(exc)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        return 130
    except OSError as exc:
        print(f"文件操作失败：{display_text(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
