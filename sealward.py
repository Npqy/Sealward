#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sealward —— 基于 scrypt + AES-256-GCM 的文件加密工具。

特性
----
* 密钥派生：scrypt（每个文件独立随机盐）
* 加密算法：AES-256-GCM，分块认证加密，可处理大文件
* 完整性：每个分块都带认证标签，文件头参与 AAD，篡改/截断会被发现
* 支持单文件、多文件、目录递归、覆盖保护、加密后删除源文件
* 加密文件后缀为 .pmx，原始文件名保存在加密文件头中

用法示例
--------
    python sealward.py encrypt 文档.pdf
    python sealward.py decrypt 文档.pdf.pmx
    python sealward.py encrypt -r ./资料 -o ./备份
    python sealward.py info 文档.pdf.pmx
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import secrets
import shutil
import stat
import struct
import sys
import tempfile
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

__version__ = "1.4.0"

ProgressCallback = Callable[[int, int], None]
StatusCallback = Callable[[str], None]

# ---------------------------------------------------------------------------
# 文件格式常量
# ---------------------------------------------------------------------------
# 保留旧魔数，确保项目改名后仍能读取已有 .pmx 文件。
MAGIC = b"PMXCRYPT"
VERSION = 1
SUFFIX = ".pmx"
FLAG_BUNDLE = 0x01
BUNDLE_MAGIC = b"SWB1"
BUNDLE_HEADER_STRUCT = struct.Struct(">4sI")
MAX_BUNDLE_MANIFEST = 8 * (1 << 20)
MAX_BUNDLE_FILES = 10_000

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
MAX_RESTORED_NAME_BYTES = 240
MAX_SCRYPT_MEMORY = 32 * (1 << 20)
MAX_SCRYPT_WORK = 1 << 20     # n * r * p 的上限，避免恶意文件头造成长时间计算
MAX_PASSWORD_FILE_LINE = 64 * 1024

# magic, 版本, 标志, 分块大小, n, r, p, 盐, nonce 前缀, 文件名长度
HEADER_STRUCT = struct.Struct(">8sBBIIII16s8sH")


class SealwardError(Exception):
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
    # OpenSSL 会为 scrypt 分配约 128 * n * r 字节。把上限限制在 32 MiB，
    # 既覆盖当前默认参数，也避免恶意文件头迫使进程申请超大内存。
    if n * r * 128 > MAX_SCRYPT_MEMORY:
        return False
    if n * r * p > MAX_SCRYPT_WORK:
        return False
    return True


def _read_header(fp: BinaryIO) -> HeaderInfo:
    raw = fp.read(HEADER_STRUCT.size)
    if len(raw) != HEADER_STRUCT.size:
        raise SealwardError("文件太小，不是有效的 .pmx 加密文件")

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
        raise SealwardError("不是有效的 .pmx 加密文件（文件头不匹配）")
    if version != VERSION:
        raise SealwardError(f"不支持的文件格式版本：{version}")
    if flags & ~FLAG_BUNDLE:
        raise SealwardError(f"不支持的文件格式标志：{flags}")
    if not _valid_params(chunk_size, n, r, p):
        raise SealwardError("文件头参数异常，文件可能已损坏")
    if name_len > MAX_NAME:
        raise SealwardError("文件头中的文件名过长，文件可能已损坏")

    name_bytes = fp.read(name_len)
    if len(name_bytes) != name_len:
        raise SealwardError("文件头不完整，文件可能被截断")
    raw += name_bytes
    try:
        name = name_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SealwardError("文件头中的文件名不是有效的 UTF-8") from exc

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


def _build_header(name: str, salt: bytes, prefix: bytes,
                  flags: int = 0) -> bytes:
    try:
        name_bytes = name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SealwardError("文件名不是有效的 UTF-8，请重命名后再加密") from exc
    if len(name_bytes) > MAX_NAME:
        raise SealwardError("文件名太长，无法写入加密文件头")
    return HEADER_STRUCT.pack(
        MAGIC,
        VERSION,
        flags,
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
    try:
        return Scrypt(
            salt=salt, length=KEY_SIZE, n=n, r=r, p=p
        ).derive(password)
    except (MemoryError, OverflowError, ValueError) as exc:
        raise SealwardError("密钥派生参数超出本机支持范围") from exc


def _nonce(prefix: bytes, index: int) -> bytes:
    if index > 0xFFFFFFFF:
        raise SealwardError("文件过大，分块序号溢出")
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
        or 0xD800 <= codepoint <= 0xDFFF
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
        raise SealwardError("输出文件不能与输入文件相同")
    if dst.exists():
        try:
            same_file = os.path.samefile(dst, src)
        except OSError:
            same_file = False
        if same_file:
            raise SealwardError("输出文件不能是输入文件的链接或别名")
        if not dst.is_file():
            raise SealwardError(f"输出路径已存在且不是普通文件：{dst}")
        if not force:
            raise SealwardError(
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
        _sync_directory(dst.parent)
        return

    if os.name == "nt":
        try:
            os.rename(tmp, dst)
        except FileExistsError as exc:
            raise SealwardError(f"输出文件已存在：{dst}") from exc
        _sync_directory(dst.parent)
        return

    try:
        os.link(tmp, dst)
    except FileExistsError as exc:
        raise SealwardError(f"输出文件已存在：{dst}") from exc
    except OSError as exc:
        try:
            _copy_exclusive(tmp, dst)
        except FileExistsError as copy_exc:
            raise SealwardError(f"输出文件已存在：{dst}") from copy_exc
        except OSError as copy_exc:
            raise SealwardError(
                "无法安全地创建输出文件（原子硬链接和排他复制均失败）："
                f"{exc}; {copy_exc}"
            ) from copy_exc
    _sync_directory(dst.parent)
    try:
        tmp.unlink()
    except OSError:
        # 输出已经成功提交，临时文件清理失败不应把成功操作报告为失败。
        pass


def _copy_exclusive(src: Path, dst: Path) -> None:
    """不支持硬链接时，用 O_EXCL 排他创建目标并复制。"""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(dst, flags, 0o600)
    try:
        fout = os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        dst.unlink(missing_ok=True)
        raise
    try:
        with fout, open(src, "rb") as fin:
            shutil.copyfileobj(fin, fout, CHUNK_SIZE)
            fout.flush()
            os.fsync(fout.fileno())
    except BaseException:
        try:
            dst.unlink()
        except FileNotFoundError:
            pass
        raise


def _sync_directory(path: Path) -> None:
    """尽力同步目录项，降低崩溃后 rename/link 丢失的概率。"""
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        # 部分网络文件系统不支持目录 fsync；文件内容已经 fsync。
        pass
    finally:
        os.close(fd)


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


_WINDOWS_FORBIDDEN_NAME_CHARS = frozenset('<>:"/\\|?*')
_WINDOWS_RESERVED_NAMES = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + [f"COM{i}" for i in range(1, 10)]
    + [f"LPT{i}" for i in range(1, 10)]
)


def _truncate_utf8_name(name: str, max_bytes: int) -> str:
    if len(name.encode("utf-8")) <= max_bytes:
        return name

    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
    suffix = Path(name).suffix
    if len(suffix.encode("utf-8")) > 32:
        suffix = ""
    stem = name[: -len(suffix)] if suffix and name != suffix else name
    marker = f"~{digest}"

    fixed_size = len(marker.encode("utf-8")) + len(suffix.encode("utf-8"))
    if fixed_size >= max_bytes:
        suffix = ""
        stem = name
        fixed_size = len(marker.encode("utf-8"))

    budget = max_bytes - fixed_size
    kept: list[str] = []
    used = 0
    for char in stem:
        encoded = char.encode("utf-8")
        if used + len(encoded) > budget:
            break
        kept.append(char)
        used += len(encoded)

    prefix = "".join(kept) or "restored"
    result = prefix + marker + suffix
    if len(result.encode("utf-8")) <= max_bytes:
        return result
    return digest + suffix


def _safe_name(name: str, src: Path) -> str:
    # 只取 basename，防止恶意文件头把文件写到其他目录；同时替换终端控制
    # 字符和双向文本控制符，避免自动恢复出带有欺骗性的文件名。
    base = Path(name.replace("\\", "/")).name
    base = "".join(
        "_" if _is_unsafe_name_char(char) or char in _WINDOWS_FORBIDDEN_NAME_CHARS
        else char
        for char in base
    )
    base = base.rstrip(" .")
    if base in ("", ".", ".."):
        if src.name.endswith(SUFFIX):
            base = src.name[: -len(SUFFIX)]
        if base in ("", ".", ".."):
            base = src.name + ".dec"

    if base.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        base = "_" + base
    return _truncate_utf8_name(base, MAX_RESTORED_NAME_BYTES)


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


def _assert_source_unchanged(
    src: Path,
    before: os.stat_result,
    after: os.stat_result,
    action: str,
) -> None:
    expected = _source_version(after)
    if _source_version(before) != expected:
        raise SealwardError(f"{action}期间源文件发生变化，为安全起见已保留源文件")
    try:
        current = src.stat()
    except OSError as exc:
        raise SealwardError(f"{action}期间检查源文件失败，已停止处理：{exc}") from exc
    if _source_version(current) != expected:
        raise SealwardError(f"{action}期间源文件路径被替换，为安全起见已保留源文件")


def _remove_source_after_processing(
    src: Path,
    before: os.stat_result,
    after: os.stat_result,
    action: str,
) -> None:
    _assert_source_unchanged(src, before, after, action)
    try:
        src.unlink()
    except OSError as exc:
        raise SealwardError(f"{action}完成，但删除源文件失败：{exc}") from exc


# ---------------------------------------------------------------------------
# 加密 / 解密
# ---------------------------------------------------------------------------
def _write_encrypted_payload(
    dst: Path,
    password: bytes,
    name: str,
    payload: Iterator[bytes],
    total: int,
    *,
    force: bool,
    flags: int = 0,
    desc: str,
    on_progress: ProgressCallback | None,
    on_status: StatusCallback | None,
    cancel: threading.Event | None,
) -> Path:
    """把任意流式内容写成一个 Sealward 加密文件。"""
    salt = secrets.token_bytes(SALT_SIZE)
    prefix = secrets.token_bytes(NONCE_PREFIX_SIZE)
    header = _build_header(name, salt, prefix, flags)
    header_digest = hashlib.sha256(header).digest()

    if on_status is not None:
        on_status("正在派生密钥…")
    key = _derive_key(password, salt)
    if cancel is not None and cancel.is_set():
        raise SealwardError("操作已取消")
    aesgcm = AESGCM(key)

    if on_status is not None:
        on_status("正在处理数据…")
    index = 0
    processed = 0
    iterator = iter(payload)
    pending = bytearray()

    def next_chunk() -> bytes | None:
        while len(pending) < CHUNK_SIZE:
            try:
                chunk = next(iterator)
            except StopIteration:
                break
            if chunk:
                pending.extend(chunk)
        if not pending:
            return None
        size = min(len(pending), CHUNK_SIZE)
        result = bytes(pending[:size])
        del pending[:size]
        return result

    with _atomic_writer(dst, overwrite=force) as fout:
        fout.write(header)
        with _progress_for(total, desc, on_progress) as bar:
            current = next_chunk()
            while current is not None:
                if cancel is not None and cancel.is_set():
                    raise SealwardError("操作已取消")
                following = next_chunk()
                final = following is None
                ciphertext = aesgcm.encrypt(
                    _nonce(prefix, index),
                    current,
                    _aad(index, final, header_digest),
                )
                fout.write(ciphertext)
                bar.update(len(current))
                processed += len(current)
                index += 1
                current = following

            if index == 0:  # 空内容也要写一个结束分块，便于校验
                fout.write(
                    aesgcm.encrypt(
                        _nonce(prefix, 0), b"", _aad(0, True, header_digest)
                    )
                )
            if processed != total:
                raise SealwardError("打包内容长度发生变化，已取消输出")
    return dst


def _bundle_label(files: list[Path]) -> str:
    first = files[0].stem or files[0].name
    suffix = f"_等{len(files)}个文件" if len(files) > 1 else ""
    return _truncate_utf8_name(first, 150 - len(suffix.encode("utf-8"))) + suffix


def _bundle_dst(files: list[Path], out: Path | None, label: str) -> Path:
    default = label + SUFFIX
    if out is None:
        return files[0].parent / default
    if out.exists() and out.is_dir():
        return out / default
    return out


def encrypt_bundle(
    files: list[Path],
    out: Path | None,
    password: bytes,
    *,
    force: bool = False,
    remove: bool = False,
    on_progress: ProgressCallback | None = None,
    on_status: StatusCallback | None = None,
    cancel: threading.Event | None = None,
) -> Path:
    """把至少两个普通文件加密打包成单个 .pmx 文件。

    包内只保存每个文件的 basename 和内容，不接受目录。解密时如果出现重名，
    会为后续文件生成带序号的安全文件名。
    """
    if len(files) < 2:
        raise SealwardError("打包加密至少需要选择两个文件")
    if len(files) > MAX_BUNDLE_FILES:
        raise SealwardError(f"一次最多打包 {MAX_BUNDLE_FILES} 个文件")

    password_length = len(password.decode("utf-8", errors="replace"))
    if password_length < MIN_PASSWORD_LENGTH:
        raise SealwardError(f"加密密码至少需要 {MIN_PASSWORD_LENGTH} 个字符")
    if cancel is not None and cancel.is_set():
        raise SealwardError("操作已取消")

    entries: list[tuple[Path, os.stat_result, int]] = []
    for src in files:
        try:
            info = src.stat()
        except OSError as exc:
            raise SealwardError(f"无法读取文件：{src}：{exc}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise SealwardError(f"只能打包普通文件，不能选择文件夹：{src}")
        entries.append((src, info, info.st_size))

    try:
        label = _bundle_label(files)
    except UnicodeError as exc:
        raise SealwardError("文件名不是有效的 UTF-8，无法打包") from exc
    dst = _bundle_dst(files, out, label)
    for src, _, _ in entries:
        _check_output(dst, src, force)

    manifest = {
        "version": 1,
        "files": [
            {"name": src.name, "size": size}
            for src, _, size in entries
        ],
    }
    try:
        manifest_bytes = json.dumps(
            manifest, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
    except UnicodeError as exc:
        raise SealwardError("文件名不是有效的 UTF-8，无法打包") from exc
    if len(manifest_bytes) > MAX_BUNDLE_MANIFEST:
        raise SealwardError("文件名信息过长，无法创建打包文件")

    preamble = (
        BUNDLE_HEADER_STRUCT.pack(BUNDLE_MAGIC, len(manifest_bytes))
        + manifest_bytes
    )
    total = len(preamble) + sum(size for _, _, size in entries)
    after_stats: list[tuple[Path, os.stat_result, os.stat_result]] = []

    def payload() -> Iterator[bytes]:
        yield preamble
        for src, before, expected_size in entries:
            try:
                with open(src, "rb") as fin:
                    opened = os.fstat(fin.fileno())
                    _assert_source_unchanged(src, before, opened, "打包")
                    remaining = expected_size
                    while remaining:
                        chunk = fin.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            raise SealwardError(
                                "打包期间源文件变短，为安全起见已停止处理"
                            )
                        remaining -= len(chunk)
                        yield chunk
                    if fin.read(1):
                        raise SealwardError(
                            "打包期间源文件变大，为安全起见已停止处理"
                        )
                    after = os.fstat(fin.fileno())
                    _assert_source_unchanged(src, before, after, "打包")
                    after_stats.append((src, before, after))
            except OSError as exc:
                raise SealwardError(f"读取文件失败：{src}：{exc}") from exc

    _write_encrypted_payload(
        dst,
        password,
        label,
        payload(),
        total,
        force=force,
        flags=FLAG_BUNDLE,
        desc=f"打包加密 {display_text(label)}",
        on_progress=on_progress,
        on_status=on_status,
        cancel=cancel,
    )

    if remove:
        for src, before, after in after_stats:
            _remove_source_after_processing(src, before, after, "打包")
    return dst


def encrypt_file(src: Path, out: Path | None, password: bytes, *,
                 force: bool = False, remove: bool = False,
                 on_progress: ProgressCallback | None = None,
                 on_status: StatusCallback | None = None,
                 cancel: threading.Event | None = None) -> Path:
    if not src.is_file():
        raise SealwardError(f"不是有效的文件：{src}")

    password_length = len(password.decode("utf-8", errors="replace"))
    if password_length < MIN_PASSWORD_LENGTH:
        raise SealwardError(f"加密密码至少需要 {MIN_PASSWORD_LENGTH} 个字符")

    if cancel is not None and cancel.is_set():
        raise SealwardError("操作已取消")

    dst = _encrypt_dst(src, out)
    _check_output(dst, src, force)

    salt = secrets.token_bytes(SALT_SIZE)
    prefix = secrets.token_bytes(NONCE_PREFIX_SIZE)
    header = _build_header(src.name, salt, prefix)
    header_digest = hashlib.sha256(header).digest()

    if on_status is not None:
        on_status("正在派生密钥…")
    key = _derive_key(password, salt)
    if cancel is not None and cancel.is_set():
        raise SealwardError("操作已取消")
    aesgcm = AESGCM(key)

    if on_status is not None:
        on_status("正在处理数据…")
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
                    raise SealwardError("操作已取消")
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
            if remove:
                _assert_source_unchanged(
                    src, source_before, source_after, "加密"
                )

    if remove and source_before is not None and source_after is not None:
        _remove_source_after_processing(src, source_before, source_after, "加密")
    return dst


def decrypt_file(src: Path, out: Path | None, password: bytes, *,
                 force: bool = False, remove: bool = False,
                 on_progress: ProgressCallback | None = None,
                 on_status: StatusCallback | None = None,
                 cancel: threading.Event | None = None) -> Path:
    if not src.is_file():
        raise SealwardError(f"不是有效的文件：{src}")

    if cancel is not None and cancel.is_set():
        raise SealwardError("操作已取消")

    source_before: os.stat_result | None = None
    source_after: os.stat_result | None = None
    with open(src, "rb") as fin:
        source_before = os.fstat(fin.fileno())
        header = _read_header(fin)
        if header.flags & FLAG_BUNDLE:
            raise SealwardError("这是多文件打包文件，请使用 decrypt_bundle 解包")

        name = _safe_name(header.name, src)
        dst = _decrypt_dst(src, out, name)
        _check_output(dst, src, force)

        if on_status is not None:
            on_status("正在派生密钥…")
        key = _derive_key(password, header.salt, header.n, header.r, header.p)
        if cancel is not None and cancel.is_set():
            raise SealwardError("操作已取消")
        aesgcm = AESGCM(key)
        header_digest = hashlib.sha256(header.raw).digest()

        if on_status is not None:
            on_status("正在处理数据…")
        total = max(0, src.stat().st_size - len(header.raw))
        index = 0
        got_final = False

        with _atomic_writer(dst, overwrite=force) as fout:
            with _progress_for(
                total, f"解密 {display_text(src.name)}", on_progress
            ) as bar:
                while True:
                    if cancel is not None and cancel.is_set():
                        raise SealwardError("操作已取消")
                    buf = fin.read(header.chunk_size + TAG_SIZE)
                    if not buf:
                        break
                    if len(buf) < TAG_SIZE:
                        raise SealwardError("加密文件不完整或已损坏")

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
                        raise SealwardError("密码错误，或文件已损坏/被篡改")

                    fout.write(plaintext)
                    bar.update(len(buf))
                    index += 1

                    if is_final:
                        if fin.read(1):
                            raise SealwardError("最终分块之后仍有数据，文件可能被拼接")
                        got_final = True
                        break

            # 必须在原子替换之前完成完整性检查：否则校验失败时
            # 目标文件已经被替换成不完整的明文。
            if index == 0:
                raise SealwardError("加密文件中没有任何数据，文件可能已损坏")
            if not got_final:
                raise SealwardError("加密文件不完整（缺少结束分块），可能被截断")
            source_after = os.fstat(fin.fileno())
            if remove:
                _assert_source_unchanged(
                    src, source_before, source_after, "解密"
                )

    if remove and source_before is not None and source_after is not None:
        _remove_source_after_processing(src, source_before, source_after, "解密")
    return dst


class _BundleExtractor:
    """流式解析解密后的打包内容，并把每个条目写入暂存目录。"""

    def __init__(self, staging: Path, encrypted_source: Path):
        self.staging = staging
        self.encrypted_source = encrypted_source
        self.buffer = bytearray()
        self.manifest_length: int | None = None
        self.entries: list[tuple[str, int, Path]] = []
        self.entry_index = 0
        self.current_fp: BinaryIO | None = None
        self.current_remaining = 0
        self._prepare_current()

    def _prepare_current(self) -> None:
        if self.entry_index >= len(self.entries):
            self.current_remaining = 0
            return
        name, size, staged = self.entries[self.entry_index]
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_BINARY", 0)
        )
        fd = os.open(staged, flags, 0o600)
        self.current_fp = os.fdopen(fd, "wb")
        self.current_remaining = size

    def _finish_current(self) -> None:
        if self.current_fp is not None:
            self.current_fp.flush()
            os.fsync(self.current_fp.fileno())
            self.current_fp.close()
            self.current_fp = None
        self.entry_index += 1
        self._prepare_current()

    def _parse_manifest(self, raw: bytes) -> None:
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise SealwardError("打包文件清单损坏或不是有效的 UTF-8") from exc
        if not isinstance(document, dict) or document.get("version") != 1:
            raise SealwardError("不支持的打包文件格式版本")
        raw_entries = document.get("files")
        if not isinstance(raw_entries, list) or not raw_entries:
            raise SealwardError("打包文件清单为空")
        if len(raw_entries) > MAX_BUNDLE_FILES:
            raise SealwardError(f"打包文件最多包含 {MAX_BUNDLE_FILES} 个文件")

        used_names: set[str] = set()
        for position, item in enumerate(raw_entries, 1):
            if not isinstance(item, dict):
                raise SealwardError("打包文件清单中的条目格式错误")
            name = item.get("name")
            size = item.get("size")
            if (
                not isinstance(name, str)
                or type(size) is not int
                or size < 0
            ):
                raise SealwardError("打包文件清单中的文件名或大小无效")

            safe = _safe_name(name, self.encrypted_source)
            candidate = safe
            duplicate = 2
            while os.path.normcase(candidate) in used_names:
                suffix = Path(candidate).suffix
                stem = candidate[: -len(suffix)] if suffix else candidate
                candidate = _truncate_utf8_name(
                    f"{stem} ({duplicate}){suffix}",
                    MAX_RESTORED_NAME_BYTES,
                )
                duplicate += 1
            used_names.add(os.path.normcase(candidate))

            staged = self.staging / f"{position:05d}.part"
            self.entries.append((candidate, size, staged))

    def feed(self, data: bytes) -> None:
        self.buffer.extend(data)

        if self.manifest_length is None:
            if len(self.buffer) < BUNDLE_HEADER_STRUCT.size:
                return
            magic, manifest_length = BUNDLE_HEADER_STRUCT.unpack(
                bytes(self.buffer[:BUNDLE_HEADER_STRUCT.size])
            )
            del self.buffer[:BUNDLE_HEADER_STRUCT.size]
            if magic != BUNDLE_MAGIC:
                raise SealwardError("打包内容标识无效")
            if manifest_length > MAX_BUNDLE_MANIFEST:
                raise SealwardError("打包文件清单过大")
            self.manifest_length = manifest_length

        if not self.entries and self.current_fp is None:
            if len(self.buffer) < self.manifest_length:
                return
            manifest = bytes(self.buffer[:self.manifest_length])
            del self.buffer[:self.manifest_length]
            self._parse_manifest(manifest)
            self._prepare_current()

        while self.buffer:
            if self.entry_index >= len(self.entries):
                raise SealwardError("打包文件末尾存在额外数据")
            if self.current_remaining == 0:
                self._finish_current()
                continue
            take = min(len(self.buffer), self.current_remaining)
            if self.current_fp is None:
                raise SealwardError("打包内容解析状态异常")
            self.current_fp.write(self.buffer[:take])
            del self.buffer[:take]
            self.current_remaining -= take
            if self.current_remaining == 0:
                self._finish_current()

    def finish(self) -> list[tuple[Path, str]]:
        if self.manifest_length is None:
            raise SealwardError("打包文件缺少清单，文件可能已截断")
        if not self.entries:
            raise SealwardError("打包文件清单不完整")
        while self.current_fp is not None and self.current_remaining == 0:
            self._finish_current()
        if self.current_fp is not None:
            self.current_fp.close()
            self.current_fp = None
        if self.entry_index != len(self.entries) or self.current_remaining:
            raise SealwardError("打包文件内容不完整，可能被截断")
        if self.buffer:
            raise SealwardError("打包文件末尾存在额外数据")
        return [(staged, name) for name, _, staged in self.entries]

    def close(self) -> None:
        if self.current_fp is not None:
            try:
                self.current_fp.close()
            finally:
                self.current_fp = None


def decrypt_bundle(
    src: Path,
    out: Path | None,
    password: bytes,
    *,
    force: bool = False,
    remove: bool = False,
    on_progress: ProgressCallback | None = None,
    on_status: StatusCallback | None = None,
    cancel: threading.Event | None = None,
) -> list[Path]:
    """解密并展开一个多文件打包 .pmx。"""
    if not src.is_file():
        raise SealwardError(f"不是有效的文件：{src}")
    if cancel is not None and cancel.is_set():
        raise SealwardError("操作已取消")

    output_dir = src.parent if out is None else out
    if output_dir.exists() and not output_dir.is_dir():
        raise SealwardError(f"解包输出路径必须是目录：{output_dir}")
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(
            prefix=".sealward-bundle-", dir=output_dir
        ))
    except OSError as exc:
        raise SealwardError(f"无法创建解包暂存目录：{exc}") from exc

    source_before: os.stat_result | None = None
    source_after: os.stat_result | None = None
    destinations: list[Path] = []
    extractor: _BundleExtractor | None = None
    try:
        with open(src, "rb") as fin:
            source_before = os.fstat(fin.fileno())
            header = _read_header(fin)
            if not header.flags & FLAG_BUNDLE:
                raise SealwardError("这不是多文件打包文件")

            if on_status is not None:
                on_status("正在派生密钥…")
            key = _derive_key(
                password, header.salt, header.n, header.r, header.p
            )
            if cancel is not None and cancel.is_set():
                raise SealwardError("操作已取消")
            aesgcm = AESGCM(key)
            header_digest = hashlib.sha256(header.raw).digest()

            if on_status is not None:
                on_status("正在解包并校验数据…")
            total = max(0, src.stat().st_size - len(header.raw))
            index = 0
            got_final = False
            extractor = _BundleExtractor(staging, src)

            with _progress_for(
                total, f"解包 {display_text(src.name)}", on_progress
            ) as bar:
                while True:
                    if cancel is not None and cancel.is_set():
                        raise SealwardError("操作已取消")
                    buf = fin.read(header.chunk_size + TAG_SIZE)
                    if not buf:
                        break
                    if len(buf) < TAG_SIZE:
                        raise SealwardError("加密文件不完整或已损坏")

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
                        raise SealwardError("密码错误，或文件已损坏/被篡改")

                    extractor.feed(plaintext)
                    bar.update(len(buf))
                    index += 1
                    if is_final:
                        if fin.read(1):
                            raise SealwardError(
                                "最终分块之后仍有数据，文件可能被拼接"
                            )
                        got_final = True
                        break

            if index == 0:
                raise SealwardError("加密文件中没有任何数据，文件可能已损坏")
            if not got_final:
                raise SealwardError("加密文件不完整（缺少结束分块），可能被截断")

            staged_files = extractor.finish()
            source_after = os.fstat(fin.fileno())
            if remove:
                _assert_source_unchanged(
                    src, source_before, source_after, "解包"
                )
            for staged, name in staged_files:
                dst = output_dir / name
                _check_output(dst, src, force)
                destinations.append(dst)

            for (staged, _), dst in zip(staged_files, destinations):
                _install_temp(staged, dst, overwrite=force)

        if remove and source_before is not None and source_after is not None:
            _remove_source_after_processing(
                src, source_before, source_after, "解包"
            )
        return destinations
    finally:
        if extractor is not None:
            extractor.close()
        shutil.rmtree(staging, ignore_errors=True)


def decrypt_path(
    src: Path,
    out: Path | None,
    password: bytes,
    *,
    force: bool = False,
    remove: bool = False,
    on_progress: ProgressCallback | None = None,
    on_status: StatusCallback | None = None,
    cancel: threading.Event | None = None,
) -> list[Path]:
    """自动识别普通加密文件和多文件打包文件。"""
    with open(src, "rb") as fp:
        header = _read_header(fp)
    if header.flags & FLAG_BUNDLE:
        return decrypt_bundle(
            src,
            out,
            password,
            force=force,
            remove=remove,
            on_progress=on_progress,
            on_status=on_status,
            cancel=cancel,
        )
    return [
        decrypt_file(
            src,
            out,
            password,
            force=force,
            remove=remove,
            on_progress=on_progress,
            on_status=on_status,
            cancel=cancel,
        )
    ]


def is_bundle_file(src: Path) -> bool:
    """返回加密文件是否为多文件打包文件。"""
    with open(src, "rb") as fp:
        return bool(_read_header(fp).flags & FLAG_BUNDLE)


# ---------------------------------------------------------------------------
# 命令行辅助
# ---------------------------------------------------------------------------
def collect_files(
    paths: list[str],
    mode: str,
    recursive: bool,
    *,
    exclude_dirs: list[Path] | None = None,
) -> list[Path]:
    files: list[Path] = []
    seen: set[str] = set()
    seen_files: set[tuple[int, int]] = set()
    excluded = {
        os.path.normcase(os.path.abspath(path))
        for path in (exclude_dirs or [])
    }

    def add(path: Path) -> None:
        key = os.path.abspath(path)
        if key in seen:
            return
        try:
            info = path.stat()
        except OSError:
            info = None
        if info is not None:
            identity = (info.st_dev, info.st_ino)
            if identity in seen_files:
                return
            seen_files.add(identity)
        seen.add(key)
        files.append(path)

    def warn_walk(error: OSError) -> None:
        print(f"警告：无法读取目录：{display_text(error)}", file=sys.stderr)

    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            if not recursive:
                raise SealwardError(f"{path} 是目录，处理目录请加 -r/--recursive")
            for root, dirs, names in os.walk(path, onerror=warn_walk):
                dirs.sort()
                dirs[:] = [
                    name for name in dirs
                    if os.path.normcase(
                        os.path.abspath(Path(root) / name)
                    ) not in excluded
                ]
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
            raise SealwardError(f"找不到文件或目录：{path}")

    if not files:
        raise SealwardError("没有找到需要处理的文件")
    return files


def _requested_output_is_directory(args: argparse.Namespace) -> bool:
    output = getattr(args, "output", None)
    if not output:
        return False
    out = Path(output).expanduser()
    if getattr(args, "command", None) in ("decrypt", "d"):
        if any(
            Path(raw).expanduser().is_file()
            and is_bundle_file(Path(raw).expanduser())
            for raw in args.files
        ):
            return True
    if getattr(args, "recursive", False) or len(args.files) > 1:
        return True
    if any(Path(raw).expanduser().is_dir() for raw in args.files):
        return True
    return out.exists() and out.is_dir()


def prepare_output(args: argparse.Namespace, files: list[Path]) -> Path | None:
    if not args.output:
        return None
    out = Path(args.output).expanduser()
    if _requested_output_is_directory(args):
        if out.exists() and not out.is_dir():
            raise SealwardError(f"此操作要求 -o 使用目录，但路径不是目录：{out}")
        out.mkdir(parents=True, exist_ok=True)
        return out
    if out.exists() and out.is_dir():
        return out
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def _input_directory_roots(args: argparse.Namespace) -> list[Path]:
    roots: list[Path] = []
    for raw in args.files:
        path = Path(raw).expanduser()
        if path.is_dir():
            roots.append(path)
    return roots


def _relative_source_path(src: Path, roots: list[Path]) -> Path:
    candidates: list[tuple[int, Path]] = []
    for root in roots:
        try:
            relative = Path(os.path.relpath(src, root))
        except ValueError:
            continue
        if relative.parts and relative.parts[0] == "..":
            continue
        candidates.append((len(os.path.abspath(root)), relative))
    if candidates:
        return max(candidates, key=lambda item: item[0])[1]
    return Path(src.name)


def _planned_destination(
    src: Path,
    rel: Path,
    output_dir: Path,
    mode: str,
) -> Path:
    parent = output_dir / rel.parent
    if mode == "encrypt":
        return parent / (rel.name + SUFFIX)
    with open(src, "rb") as fp:
        header = _read_header(fp)
    return parent / _safe_name(header.name, src)


def build_output_plan(
    args: argparse.Namespace,
    files: list[Path],
    mode: str,
) -> list[tuple[Path, Path | None]]:
    """预计算所有输出目标，提前发现重名和已有文件冲突。"""
    out = prepare_output(args, files)
    if out is None:
        return [(src, None) for src in files]

    roots = _input_directory_roots(args)
    use_directory = _requested_output_is_directory(args) or out.is_dir()
    if not use_directory and len(files) != 1:
        raise SealwardError(f"处理多个文件时，-o 必须是目录：{out}")

    plan: list[tuple[Path, Path | None]] = []
    destinations: dict[str, Path] = {}
    for src in files:
        source_is_bundle = mode == "decrypt" and is_bundle_file(src)
        if use_directory:
            if source_is_bundle:
                dst = out
            else:
                rel = _relative_source_path(src, roots)
                dst = _planned_destination(src, rel, out, mode)
        else:
            if source_is_bundle:
                raise SealwardError(
                    f"解包多文件打包文件时，-o 必须是输出目录：{out}"
                )
            dst = out

        if not source_is_bundle:
            destination_key = os.path.normcase(os.path.abspath(dst))
            previous = destinations.get(destination_key)
            if previous is not None:
                raise SealwardError(
                    "多个源文件会写入同一输出路径，请调整输入或输出目录："
                    f"{display_text(previous)} 与 {display_text(src)}"
                )
            destinations[destination_key] = src
            _check_output(dst, src, getattr(args, "force", False))
        plan.append((src, dst))
    return plan


def _require_password_length(value: str | bytes) -> None:
    text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
    if len(text) < MIN_PASSWORD_LENGTH:
        raise SealwardError(f"加密密码至少需要 {MIN_PASSWORD_LENGTH} 个字符")


def _read_password_file(path_value: str) -> bytes:
    path = Path(path_value).expanduser()
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise SealwardError(f"密码文件不是普通文件：{path}")
        if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            print(
                "警告：密码文件对其他用户可读，建议执行 "
                f"chmod 600 {display_text(path)}",
                file=sys.stderr,
            )
        with path.open("rb") as fp:
            line = fp.readline(MAX_PASSWORD_FILE_LINE + 1)
    except OSError as exc:
        raise SealwardError(f"读取密码文件失败：{exc}") from exc

    if len(line) > MAX_PASSWORD_FILE_LINE:
        raise SealwardError("密码文件的第一行过长")
    return line.rstrip(b"\r\n")


def read_password(args: argparse.Namespace, *, confirm: bool) -> bytes:
    if args.password_env:
        value = os.environ.get(args.password_env)
        if value is None:
            raise SealwardError(f"环境变量 {args.password_env} 未设置")
        if not value:
            raise SealwardError("密码不能为空")
        if confirm:
            _require_password_length(value)
        return value.encode("utf-8")

    if args.password_file:
        line = _read_password_file(args.password_file)
        if not line:
            raise SealwardError("密码文件内容为空")
        if confirm:
            _require_password_length(line)
        return line

    env = os.environ.get("SEALWARD_PASSWORD")
    if env is None:
        env = os.environ.get("PMXCRYPT_PASSWORD")
    if env is not None:
        if not env:
            raise SealwardError("密码不能为空")
        if confirm:
            _require_password_length(env)
        return env.encode("utf-8")

    if not sys.stdin.isatty():
        raise SealwardError(
            "当前不是交互式终端，请使用 --password-env 或 --password-file 提供密码"
        )

    first = getpass.getpass("请输入密码：")
    if not first:
        raise SealwardError("密码不能为空")
    if confirm:
        _require_password_length(first)
        second = getpass.getpass("请再次输入密码：")
        if first != second:
            raise SealwardError("两次输入的密码不一致")
    return first.encode("utf-8")


def _run_file_plan(
    plan: list[tuple[Path, Path | None]],
    password: bytes,
    *,
    operation: Callable[..., Path | list[Path]],
    action: str,
    force: bool,
    remove: bool,
) -> int:
    succeeded = 0
    failures: list[tuple[Path, str]] = []

    for index, (src, dst) in enumerate(plan, 1):
        prefix = f"[{index}/{len(plan)}] " if len(plan) > 1 else ""
        print(f"{prefix}{action} {display_text(src)}", file=sys.stderr)
        try:
            result = operation(
                src,
                dst,
                password,
                force=force,
                remove=remove,
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            message = display_text(exc)
            failures.append((src, message))
            print(f"{prefix}失败：{message}", file=sys.stderr)
            continue
        succeeded += 1
        results = result if isinstance(result, list) else [result]
        for output in results:
            print(f"{prefix}完成 -> {display_text(output)}", file=sys.stderr)

    if failures:
        print(
            f"{action}结束：成功 {succeeded} 个，失败 {len(failures)} 个。",
            file=sys.stderr,
        )
        return 1
    print(f"已{action} {succeeded} 个文件。")
    return 0


def _output_exclusion(args: argparse.Namespace) -> list[Path] | None:
    if (
        getattr(args, "output", None)
        and _requested_output_is_directory(args)
    ):
        return [Path(args.output).expanduser()]
    return None


def cmd_encrypt(args: argparse.Namespace) -> int:
    if getattr(args, "bundle", False):
        if args.recursive:
            raise SealwardError("打包加密不能使用 -r/--recursive")
        if any(Path(raw).expanduser().is_dir() for raw in args.files):
            raise SealwardError("打包加密只能选择文件，不能选择文件夹")
        files = collect_files(args.files, "encrypt", False)
        output = Path(args.output).expanduser() if args.output else None
        password = read_password(args, confirm=True)
        result = encrypt_bundle(
            files,
            output,
            password,
            force=args.force,
            remove=args.remove,
        )
        print(f"已打包加密 {len(files)} 个文件 -> {display_text(result)}")
        return 0

    files = collect_files(
        args.files,
        "encrypt",
        args.recursive,
        exclude_dirs=_output_exclusion(args),
    )
    plan = build_output_plan(args, files, "encrypt")
    password = read_password(args, confirm=True)
    return _run_file_plan(
        plan,
        password,
        operation=encrypt_file,
        action="加密",
        force=args.force,
        remove=args.remove,
    )


def cmd_decrypt(args: argparse.Namespace) -> int:
    files = collect_files(
        args.files,
        "decrypt",
        args.recursive,
        exclude_dirs=_output_exclusion(args),
    )
    plan = build_output_plan(args, files, "decrypt")
    password = read_password(args, confirm=False)
    return _run_file_plan(
        plan,
        password,
        operation=decrypt_path,
        action="解密",
        force=args.force,
        remove=args.remove,
    )


def cmd_info(args: argparse.Namespace) -> int:
    path = Path(args.file).expanduser()
    if not path.is_file():
        raise SealwardError(f"找不到文件：{path}")
    with open(path, "rb") as fp:
        header = _read_header(fp)
        fp.seek(0, os.SEEK_END)
        file_size = fp.tell()
    cipher_size = max(0, file_size - len(header.raw))

    print(f"文件：        {display_text(path)}")
    print(f"格式版本：    {header.version}")
    print(f"原始文件名：  {display_text(header.name)}")
    print(
        "文件类型：    "
        + ("多文件打包" if header.flags & FLAG_BUNDLE else "单文件")
    )
    print("加密算法：    AES-256-GCM（分块认证加密）")
    print(f"分块大小：    {format_size(header.chunk_size)}")
    print(f"密钥派生：    scrypt (n={header.n}, r={header.r}, p={header.p})")
    print(f"文件头大小：  {len(header.raw)} 字节")
    print(f"密文总大小：  {format_size(cipher_size)}")
    print(f"文件总大小：  {format_size(file_size)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sealward",
        description="Sealward —— 基于 scrypt + AES-256-GCM 的文件加密工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  sealward encrypt 文档.pdf\n"
            "  sealward decrypt 文档.pdf.pmx\n"
            "  sealward encrypt -r ./资料 -o ./备份\n"
            "  sealward info 文档.pdf.pmx\n"
            "\n"
            "密码默认交互输入；也可使用环境变量 SEALWARD_PASSWORD，\n"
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
            help=(
                "输出文件或输出目录；多文件、目录输入或 -r 时按目录处理，"
                "并保留相对目录结构"
            ),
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
    enc.add_argument(
        "--bundle",
        action="store_true",
        help="把多个普通文件打包加密成一个 .pmx 文件",
    )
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
    except SealwardError as exc:
        print(f"错误：{display_text(exc)}", file=sys.stderr)
        return 1
    except (MemoryError, UnicodeError) as exc:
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
