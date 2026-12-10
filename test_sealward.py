#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sealward 核心功能的自动化测试。"""

from __future__ import annotations

import argparse
import contextlib
import errno
import io
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import sealward

PASSWORD = b"correct horse battery staple"
WRONG_PASSWORD = b"this password is wrong"


class SealwardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def _main(self, args: list[str], password: bytes = PASSWORD) -> int:
        with mock.patch.dict(
            os.environ,
            {"SEALWARD_PASSWORD": password.decode("utf-8")},
        ):
            return sealward.main(args)

    def _round_trip(self, data: bytes, tag: str = "source") -> bytes:
        source = self._write(f"{tag}.bin", data)
        encrypted = self.dir / f"{tag}.pmx"
        restored = self.dir / f"{tag}.restored"
        sealward.encrypt_file(source, encrypted, PASSWORD)
        sealward.decrypt_file(encrypted, restored, PASSWORD)
        return restored.read_bytes()

    def test_legacy_file_format_identifier_is_preserved(self) -> None:
        self.assertEqual(sealward.MAGIC, b"PMXCRYPT")
        self.assertEqual(sealward.SUFFIX, ".pmx")

    def test_round_trip_binary_file(self) -> None:
        data = os.urandom(sealward.CHUNK_SIZE + 317)
        self.assertEqual(self._round_trip(data), data)

    def test_empty_file(self) -> None:
        self.assertEqual(self._round_trip(b"", tag="empty"), b"")

    def test_chunk_boundary_sizes(self) -> None:
        for size in (sealward.CHUNK_SIZE, 2 * sealward.CHUNK_SIZE):
            with self.subTest(size=size):
                data = os.urandom(size)
                self.assertEqual(self._round_trip(data, tag=f"size-{size}"), data)

    def test_unicode_filename_is_restored(self) -> None:
        source = self._write("报告 2026.txt", "机密内容".encode("utf-8"))
        encrypted = sealward.encrypt_file(
            source, self.dir / "报告.pmx", PASSWORD
        )
        output_dir = self.dir / "恢复"
        output_dir.mkdir()
        restored = sealward.decrypt_file(encrypted, output_dir, PASSWORD)
        self.assertEqual(restored.name, "报告 2026.txt")
        self.assertEqual(restored.read_bytes(), "机密内容".encode("utf-8"))

    @unittest.skipUnless(os.name == "posix", "POSIX 文件名支持任意字节")
    def test_non_utf8_filename_is_reported_without_traceback(self) -> None:
        raw_path = os.fsencode(self.dir) + b"/bad-\xff.txt"
        fd = os.open(raw_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        source = Path(os.fsdecode(raw_path))

        with self.assertRaisesRegex(sealward.SealwardError, "有效的 UTF-8"):
            sealward.encrypt_file(source, None, PASSWORD)

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = self._main(["encrypt", str(source)])
        self.assertEqual(result, 1)
        self.assertIn("有效的 UTF-8", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_wrong_password_leaves_no_output(self) -> None:
        source = self._write("secret.txt", b"top secret")
        encrypted = sealward.encrypt_file(
            source, self.dir / "secret.pmx", PASSWORD
        )
        output = self.dir / "plain.txt"

        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_file(encrypted, output, WRONG_PASSWORD)

        self.assertFalse(output.exists())
        self.assertEqual(list(self.dir.glob(".*.tmp-*")), [])

    def test_tampering_is_rejected(self) -> None:
        source = self._write("data.bin", os.urandom(4096))
        encrypted = sealward.encrypt_file(
            source, self.dir / "data.pmx", PASSWORD
        )
        damaged = bytearray(encrypted.read_bytes())
        damaged[-1] ^= 1
        encrypted.write_bytes(damaged)

        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_file(
                encrypted, self.dir / "data.out", PASSWORD
            )
        self.assertFalse((self.dir / "data.out").exists())

    def test_appended_data_is_rejected(self) -> None:
        source = self._write("append.bin", b"original")
        encrypted = sealward.encrypt_file(
            source, self.dir / "append.pmx", PASSWORD
        )
        with encrypted.open("ab") as fp:
            fp.write(b"extra")
        output = self.dir / "append.out"

        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_file(encrypted, output, PASSWORD)

        self.assertFalse(output.exists())

    def test_truncation_is_rejected(self) -> None:
        source = self._write("data.bin", os.urandom(4096))
        encrypted = sealward.encrypt_file(
            source, self.dir / "data.pmx", PASSWORD
        )
        data = encrypted.read_bytes()
        encrypted.write_bytes(data[:-10])

        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_file(
                encrypted, self.dir / "data.out", PASSWORD
            )
        self.assertFalse((self.dir / "data.out").exists())

    def test_truncation_at_chunk_boundary_keeps_existing_output(self) -> None:
        """截断点落在完整分块边界时，也不能替换已有目标文件。"""
        source = self._write(
            "boundary.bin", os.urandom(2 * sealward.CHUNK_SIZE + 123)
        )
        encrypted = sealward.encrypt_file(
            source, self.dir / "boundary.pmx", PASSWORD
        )

        header_size = sealward.HEADER_STRUCT.size + len(
            source.name.encode("utf-8")
        )
        keep_size = header_size + sealward.CHUNK_SIZE + sealward.TAG_SIZE
        encrypted.write_bytes(encrypted.read_bytes()[:keep_size])

        existing = self.dir / "existing.out"
        existing.write_bytes(b"keep me")

        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_file(encrypted, existing, PASSWORD, force=True)

        self.assertEqual(existing.read_bytes(), b"keep me")
        self.assertEqual(list(self.dir.glob(".*.tmp-*")), [])

        fresh = self.dir / "fresh.out"
        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_file(encrypted, fresh, PASSWORD)
        self.assertFalse(fresh.exists())

    def test_header_only_file_is_rejected(self) -> None:
        source = self._write("header.txt", b"data")
        encrypted = sealward.encrypt_file(
            source, self.dir / "header.pmx", PASSWORD
        )
        header_size = sealward.HEADER_STRUCT.size + len(
            source.name.encode("utf-8")
        )
        encrypted.write_bytes(encrypted.read_bytes()[:header_size])

        output = self.dir / "header.out"
        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_file(encrypted, output, PASSWORD)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.dir.glob(".*.tmp-*")), [])

    def test_invalid_header_is_rejected(self) -> None:
        bogus = self._write("bogus.pmx", b"not an encrypted file" * 10)
        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_file(bogus, self.dir / "out.bin", PASSWORD)

    def test_unknown_header_flags_are_rejected(self) -> None:
        source = self._write("flags.txt", b"data")
        encrypted = sealward.encrypt_file(
            source, self.dir / "flags.pmx", PASSWORD
        )
        data = bytearray(encrypted.read_bytes())
        data[9] = 2  # flags 是固定头部中 version 后的一个字节
        encrypted.write_bytes(data)

        with self.assertRaisesRegex(sealward.SealwardError, "格式标志"):
            sealward.decrypt_file(encrypted, self.dir / "flags.out", PASSWORD)

    def test_excessive_scrypt_work_factor_is_rejected(self) -> None:
        header = sealward.HEADER_STRUCT.pack(
            sealward.MAGIC,
            sealward.VERSION,
            0,
            sealward.CHUNK_SIZE,
            sealward.SCRYPT_N,
            sealward.SCRYPT_R,
            16,
            b"s" * sealward.SALT_SIZE,
            b"n" * sealward.NONCE_PREFIX_SIZE,
            0,
        )
        malicious = self._write("expensive.pmx", header)

        with self.assertRaisesRegex(sealward.SealwardError, "参数异常"):
            sealward.decrypt_file(
                malicious, self.dir / "expensive.out", PASSWORD
            )

    def test_excessive_scrypt_memory_is_rejected(self) -> None:
        header = sealward.HEADER_STRUCT.pack(
            sealward.MAGIC,
            sealward.VERSION,
            0,
            sealward.CHUNK_SIZE,
            1 << 20,
            1,
            1,
            b"s" * sealward.SALT_SIZE,
            b"n" * sealward.NONCE_PREFIX_SIZE,
            0,
        )
        malicious = self._write("memory.pmx", header)

        with self.assertRaisesRegex(sealward.SealwardError, "参数异常"):
            sealward.decrypt_file(
                malicious, self.dir / "memory.out", PASSWORD
            )

    def test_scrypt_memory_error_is_converted_to_user_error(self) -> None:
        class RejectingScrypt:
            def __init__(self, **_kwargs) -> None:
                pass

            def derive(self, _password: bytes) -> bytes:
                raise MemoryError("not enough memory")

        source = self._write("scrypt.txt", b"data")
        with mock.patch.object(sealward, "Scrypt", RejectingScrypt):
            with self.assertRaisesRegex(sealward.SealwardError, "密钥派生参数"):
                sealward.encrypt_file(
                    source, self.dir / "scrypt.pmx", PASSWORD
                )
        self.assertFalse((self.dir / "scrypt.pmx").exists())

    def test_existing_output_is_not_overwritten(self) -> None:
        source = self._write("source.txt", b"data")
        output = self.dir / "source.pmx"
        output.write_bytes(b"keep me")

        with self.assertRaises(sealward.SealwardError):
            sealward.encrypt_file(source, output, PASSWORD)

        self.assertEqual(output.read_bytes(), b"keep me")

    def test_atomic_commit_does_not_clobber_at_commit_time(self) -> None:
        output = self.dir / "race.out"
        output.write_bytes(b"created by another process")

        with self.assertRaises(sealward.SealwardError):
            with sealward._atomic_writer(output, overwrite=False) as fp:
                fp.write(b"replacement")

        self.assertEqual(output.read_bytes(), b"created by another process")
        self.assertEqual(list(self.dir.glob(".*.tmp-*")), [])

    def test_exclusive_copy_fallback_when_hardlinks_are_unsupported(self) -> None:
        output = self.dir / "fallback.out"
        link_error = OSError(errno.EOPNOTSUPP, "hard links unsupported")

        with mock.patch.object(sealward.os, "link", side_effect=link_error):
            with sealward._atomic_writer(output, overwrite=False) as fp:
                fp.write(b"fallback data")

        self.assertEqual(output.read_bytes(), b"fallback data")
        self.assertEqual(list(self.dir.glob(".*.tmp-*")), [])

    def test_recursive_output_preserves_directory_structure(self) -> None:
        source_dir = self.dir / "input"
        for directory, content in (("a", b"first"), ("b", b"second")):
            target = source_dir / directory / "same.txt"
            target.parent.mkdir(parents=True)
            target.write_bytes(content)
        encrypted_dir = self.dir / "encrypted"

        result = self._main([
            "encrypt", "-r", str(source_dir), "-o", str(encrypted_dir)
        ])

        self.assertEqual(result, 0)
        self.assertTrue(encrypted_dir.is_dir())
        self.assertTrue((encrypted_dir / "a" / "same.txt.pmx").is_file())
        self.assertTrue((encrypted_dir / "b" / "same.txt.pmx").is_file())

        restored_dir = self.dir / "restored"
        result = self._main([
            "decrypt", "-r", str(encrypted_dir), "-o", str(restored_dir)
        ])
        self.assertEqual(result, 0)
        self.assertEqual((restored_dir / "a" / "same.txt").read_bytes(), b"first")
        self.assertEqual((restored_dir / "b" / "same.txt").read_bytes(), b"second")

    def test_recursive_output_path_is_created_as_directory_for_one_file(self) -> None:
        source = self.dir / "only" / "single.txt"
        source.parent.mkdir()
        source.write_bytes(b"single")
        output = self.dir / "not-an-existing-output-file"

        result = self._main([
            "encrypt", "-r", str(source.parent), "-o", str(output)
        ])

        self.assertEqual(result, 0)
        self.assertTrue(output.is_dir())
        self.assertTrue((output / "single.txt.pmx").is_file())

    def test_output_name_collision_is_rejected_before_processing(self) -> None:
        first = self.dir / "a" / "same.txt"
        second = self.dir / "b" / "same.txt"
        first.parent.mkdir()
        second.parent.mkdir()
        first.write_bytes(b"first")
        second.write_bytes(b"second")
        output = self.dir / "output"

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = self._main([
                "encrypt", str(first), str(second), "-o", str(output)
            ])

        self.assertEqual(result, 1)
        self.assertIn("同一输出路径", stderr.getvalue())
        self.assertEqual(list(output.glob("**/*.pmx")), [])

    def test_cli_continues_after_one_file_fails(self) -> None:
        first = self._write("first.txt", b"first")
        second = self._write("second.txt", b"second")
        encrypted_first = sealward.encrypt_file(
            first, self.dir / "first.pmx", PASSWORD
        )
        encrypted_second = sealward.encrypt_file(
            second, self.dir / "second.pmx", PASSWORD
        )
        damaged = bytearray(encrypted_first.read_bytes())
        damaged[-1] ^= 1
        encrypted_first.write_bytes(damaged)
        output = self.dir / "batch-output"

        result = self._main([
            "decrypt",
            str(encrypted_first),
            str(encrypted_second),
            "-o",
            str(output),
        ])

        self.assertEqual(result, 1)
        self.assertFalse((output / "first.txt").exists())
        self.assertEqual((output / "second.txt").read_bytes(), b"second")

    def test_collect_files_excludes_output_directory_and_hardlinks(self) -> None:
        root = self.dir / "collect"
        output = root / "output"
        output.mkdir(parents=True)
        (output / "old.pmx").write_bytes(b"ignored")
        source = root / "source.pmx"
        source.write_bytes(b"source")

        files = sealward.collect_files(
            [str(root)],
            "decrypt",
            True,
            exclude_dirs=[output],
        )
        self.assertEqual(files, [source])

        if os.name == "posix":
            alias = root / "alias.pmx"
            os.link(source, alias)
            files = sealward.collect_files(
                [str(root)],
                "decrypt",
                True,
                exclude_dirs=[output],
            )
            self.assertEqual(len(files), 1)

    def test_argparse_errors_use_exit_code_two(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                sealward.main(["encrypt"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("usage:", stderr.getvalue())

    @unittest.skipUnless(os.name == "posix", "硬链接测试仅适用于 POSIX")
    def test_output_alias_of_source_is_rejected(self) -> None:
        source = self._write("original.txt", b"must stay unchanged")
        output = self.dir / "hardlink.txt"
        os.link(source, output)

        with self.assertRaisesRegex(sealward.SealwardError, "链接或别名"):
            sealward.encrypt_file(source, output, PASSWORD, force=True)

        self.assertEqual(source.read_bytes(), b"must stay unchanged")
        self.assertEqual(output.read_bytes(), b"must stay unchanged")

    def test_overwrite_flag_replaces_output(self) -> None:
        source = self._write("source.txt", b"data")
        output = self.dir / "source.pmx"
        output.write_bytes(b"old")
        sealward.encrypt_file(source, output, PASSWORD, force=True)
        self.assertEqual(
            output.read_bytes()[: len(sealward.MAGIC)], sealward.MAGIC
        )

    @unittest.skipUnless(os.name == "posix", "仅 POSIX 检查权限")
    def test_output_permissions_are_private(self) -> None:
        source = self._write("secret.txt", b"secret")
        encrypted = sealward.encrypt_file(
            source, self.dir / "secret.pmx", PASSWORD
        )
        restored = sealward.decrypt_file(
            encrypted, self.dir / "secret.out", PASSWORD
        )
        self.assertEqual(encrypted.stat().st_mode & 0o777, 0o600)
        self.assertEqual(restored.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(os.name == "posix", "POSIX 文件名支持控制字符")
    def test_terminal_controls_are_escaped_and_not_restored(self) -> None:
        source = self._write("evil\n\x1b[31m.txt", b"data")
        encrypted = sealward.encrypt_file(
            source, self.dir / "evil.pmx", PASSWORD
        )

        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            self.assertEqual(
                sealward.cmd_info(argparse.Namespace(file=str(encrypted))),
                0,
            )
        self.assertNotIn("\x1b", captured.getvalue())
        self.assertNotIn("evil\n", captured.getvalue())
        self.assertIn("\\x1b", captured.getvalue())

        output_dir = self.dir / "restored"
        output_dir.mkdir()
        restored = sealward.decrypt_file(encrypted, output_dir, PASSWORD)
        self.assertEqual(restored.name, "evil__[31m.txt")
        self.assertFalse(
            any(ord(char) < 0x20 for char in restored.name)
        )

    def test_password_file_reads_only_first_line(self) -> None:
        password_file = self._write(
            "password.txt", PASSWORD + b"\r\nignored\n"
        )
        if os.name == "posix":
            password_file.chmod(0o600)
        args = argparse.Namespace(
            password_env=None,
            password_file=str(password_file),
        )

        self.assertEqual(
            sealward.read_password(args, confirm=False),
            PASSWORD,
        )

    def test_legacy_password_environment_variable_is_supported(self) -> None:
        args = argparse.Namespace(password_env=None, password_file=None)
        with mock.patch.dict(os.environ, {"PMXCRYPT_PASSWORD": PASSWORD.decode()}):
            os.environ.pop("SEALWARD_PASSWORD", None)
            self.assertEqual(
                sealward.read_password(args, confirm=False),
                PASSWORD,
            )

    def test_progress_callback(self) -> None:
        data = os.urandom(sealward.CHUNK_SIZE + 10)
        source = self._write("progress.bin", data)
        calls: list[tuple[int, int]] = []

        sealward.encrypt_file(
            source,
            self.dir / "progress.pmx",
            PASSWORD,
            on_progress=lambda done, total: calls.append((done, total)),
        )

        self.assertTrue(calls)
        self.assertEqual(calls[-1], (len(data), len(data)))
        self.assertEqual(calls[0], (0, len(data)))

    def test_bundle_round_trip_restores_multiple_files(self) -> None:
        first_dir = self.dir / "first"
        second_dir = self.dir / "second"
        first_dir.mkdir()
        second_dir.mkdir()
        first = first_dir / "同名.txt"
        second = second_dir / "同名.txt"
        empty = first_dir / "empty.bin"
        first.write_bytes(b"first")
        second.write_bytes(os.urandom(sealward.CHUNK_SIZE + 17))
        empty.write_bytes(b"")

        packaged = sealward.encrypt_bundle(
            [first, second, empty],
            self.dir / "bundle.pmx",
            PASSWORD,
        )
        self.assertEqual(packaged.name, "bundle.pmx")
        self.assertTrue(sealward.is_bundle_file(packaged))

        output = self.dir / "unpacked"
        restored = sealward.decrypt_path(packaged, output, PASSWORD)
        self.assertEqual(
            [path.name for path in restored],
            ["同名.txt", "同名 (2).txt", "empty.bin"],
        )
        self.assertEqual(restored[0].read_bytes(), b"first")
        self.assertEqual(
            restored[1].read_bytes(), second.read_bytes()
        )
        self.assertEqual(restored[2].read_bytes(), b"")

    def test_bundle_rejects_directories(self) -> None:
        source = self._write("source.txt", b"data")
        folder = self.dir / "folder"
        folder.mkdir()

        with self.assertRaisesRegex(sealward.SealwardError, "不能选择文件夹"):
            sealward.encrypt_bundle(
                [source, folder],
                self.dir / "bundle.pmx",
                PASSWORD,
            )
        self.assertFalse((self.dir / "bundle.pmx").exists())

    def test_bundle_wrong_password_leaves_no_restored_files(self) -> None:
        first = self._write("one.txt", b"one")
        second = self._write("two.txt", b"two")
        packaged = sealward.encrypt_bundle(
            [first, second],
            self.dir / "bundle.pmx",
            PASSWORD,
        )
        output = self.dir / "unpacked"

        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_path(packaged, output, WRONG_PASSWORD)

        self.assertEqual(
            list(output.glob("*")) if output.exists() else [],
            [],
        )
        self.assertEqual(list(output.glob(".sealward-bundle-*")), [])

    def test_bundle_tampering_leaves_no_restored_files(self) -> None:
        first = self._write("one.txt", b"one")
        second = self._write("two.txt", b"two")
        packaged = sealward.encrypt_bundle(
            [first, second],
            self.dir / "bundle.pmx",
            PASSWORD,
        )
        damaged = bytearray(packaged.read_bytes())
        damaged[-1] ^= 1
        packaged.write_bytes(damaged)
        output = self.dir / "unpacked"

        with self.assertRaises(sealward.SealwardError):
            sealward.decrypt_path(packaged, output, PASSWORD)

        self.assertFalse((output / "one.txt").exists())
        self.assertFalse((output / "two.txt").exists())
        self.assertEqual(list(output.glob(".sealward-bundle-*")), [])

    def test_bundle_remove_sources_after_successful_pack_and_unpack(self) -> None:
        first = self._write("one.txt", b"one")
        second = self._write("two.txt", b"two")
        packaged = sealward.encrypt_bundle(
            [first, second],
            self.dir / "bundle.pmx",
            PASSWORD,
            remove=True,
        )
        self.assertFalse(first.exists())
        self.assertFalse(second.exists())

        output = self.dir / "unpacked"
        restored = sealward.decrypt_path(
            packaged,
            output,
            PASSWORD,
            remove=True,
        )
        self.assertFalse(packaged.exists())
        self.assertEqual([path.name for path in restored], ["one.txt", "two.txt"])
        self.assertEqual([path.read_bytes() for path in restored], [b"one", b"two"])

    def test_cli_bundle_encrypt_and_automatic_unpack(self) -> None:
        first = self._write("first.txt", b"first")
        second = self._write("second.txt", b"second")
        packaged = self.dir / "cli-bundle.pmx"

        self.assertEqual(
            self._main([
                "encrypt",
                "--bundle",
                str(first),
                str(second),
                "-o",
                str(packaged),
            ]),
            0,
        )
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            self.assertEqual(
                sealward.cmd_info(argparse.Namespace(file=str(packaged))),
                0,
            )
        self.assertIn("多文件打包", captured.getvalue())

        output = self.dir / "cli-unpacked"
        self.assertEqual(
            self._main([
                "decrypt",
                str(packaged),
                "-o",
                str(output),
            ]),
            0,
        )
        self.assertEqual((output / "first.txt").read_bytes(), b"first")
        self.assertEqual((output / "second.txt").read_bytes(), b"second")

    def test_decrypt_progress_reaches_ciphertext_total(self) -> None:
        source = self._write("decrypt-progress.txt", b"one small file")
        encrypted = sealward.encrypt_file(
            source, self.dir / "decrypt-progress.pmx", PASSWORD
        )
        calls: list[tuple[int, int]] = []

        sealward.decrypt_file(
            encrypted,
            self.dir / "decrypt-progress.out",
            PASSWORD,
            on_progress=lambda done, total: calls.append((done, total)),
        )

        self.assertTrue(calls)
        self.assertEqual(calls[0][0], 0)
        self.assertEqual(calls[-1][0], calls[-1][1])

    def test_info_reports_ciphertext_size_without_header(self) -> None:
        source = self._write("info.txt", b"six byt")
        encrypted = sealward.encrypt_file(
            source, self.dir / "info.pmx", PASSWORD
        )
        with open(encrypted, "rb") as fp:
            header = sealward._read_header(fp)
        expected = encrypted.stat().st_size - len(header.raw)

        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            self.assertEqual(
                sealward.cmd_info(argparse.Namespace(file=str(encrypted))),
                0,
            )

        self.assertIn(
            f"密文总大小：  {sealward.format_size(expected)}",
            captured.getvalue(),
        )
        self.assertIn(
            f"文件总大小：  {sealward.format_size(encrypted.stat().st_size)}",
            captured.getvalue(),
        )

    def test_restored_name_is_limited_and_portable(self) -> None:
        source = self.dir / "safe.pmx"
        safe = sealward._safe_name("字" * 1000 + ".txt", source)
        self.assertLessEqual(
            len(safe.encode("utf-8")),
            sealward.MAX_RESTORED_NAME_BYTES,
        )
        self.assertTrue(safe.endswith(".txt"))
        self.assertIn("~", safe)
        self.assertEqual(sealward._safe_name("CON.txt", source), "_CON.txt")
        self.assertEqual(
            sealward._safe_name('bad<>:"|?*.txt', source),
            "bad_______.txt",
        )

    def test_cancel_before_start(self) -> None:
        source = self._write("cancel.txt", b"x" * 100)
        event = threading.Event()
        event.set()

        with self.assertRaises(sealward.SealwardError):
            sealward.encrypt_file(
                source,
                self.dir / "cancel.pmx",
                PASSWORD,
                cancel=event,
            )
        self.assertFalse((self.dir / "cancel.pmx").exists())

    def test_remove_does_not_commit_output_when_source_changes(self) -> None:
        source = self._write("changing.txt", b"x" * 4096)
        changed = False

        def on_progress(done: int, total: int) -> None:
            nonlocal changed
            if done >= total and not changed:
                changed = True
                with source.open("ab") as fp:
                    fp.write(b"late data")

        with self.assertRaisesRegex(sealward.SealwardError, "源文件发生变化"):
            sealward.encrypt_file(
                source,
                self.dir / "changing.pmx",
                PASSWORD,
                remove=True,
                on_progress=on_progress,
            )

        self.assertTrue(source.exists())
        self.assertFalse((self.dir / "changing.pmx").exists())
        self.assertEqual(list(self.dir.glob(".*.tmp-*")), [])

    def test_remove_does_not_commit_output_when_encrypted_source_changes(
        self,
    ) -> None:
        source = self._write("changing-encrypted.txt", b"x" * 4096)
        encrypted = sealward.encrypt_file(
            source, self.dir / "changing-encrypted.pmx", PASSWORD
        )
        original = encrypted.stat()
        changed = False

        def on_progress(done: int, total: int) -> None:
            nonlocal changed
            if done >= total and not changed:
                changed = True
                os.utime(
                    encrypted,
                    ns=(original.st_atime_ns, original.st_mtime_ns + 1_000_000),
                )

        with self.assertRaisesRegex(sealward.SealwardError, "源文件发生变化"):
            sealward.decrypt_file(
                encrypted,
                self.dir / "changing-encrypted.out",
                PASSWORD,
                remove=True,
                on_progress=on_progress,
            )

        self.assertTrue(encrypted.exists())
        self.assertFalse((self.dir / "changing-encrypted.out").exists())
        self.assertEqual(list(self.dir.glob(".*.tmp-*")), [])

    def test_short_encryption_password_is_rejected(self) -> None:
        source = self._write("short.txt", b"data")
        with self.assertRaises(sealward.SealwardError):
            sealward.encrypt_file(
                source,
                self.dir / "short.pmx",
                b"short",
            )
        self.assertFalse((self.dir / "short.pmx").exists())


if __name__ == "__main__":
    unittest.main()
