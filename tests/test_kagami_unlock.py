"""Pure-stdlib unit tests for kagami_unlock security, integrity, and protocol guards."""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import tempfile
import unittest
from unittest import mock

from kagami_unlock import adfu, cli, ftl, nand_client, patches
from kagami_unlock.usb_transport import ActionsDeviceInfo


def _build_synthetic_config(values: dict[str, int], *, corrupt_checksum: bool = False) -> bytes:
    """Build a valid 30,720-byte synthetic CONFIG.BIN matching parse_config_entries()."""
    buf = bytearray(patches.CONFIG_SIZE)
    bucket_off = 16
    node_off = 0x2000
    val_off = 0x4000

    for key, val in values.items():
        key_bytes = key.encode("ascii") + b"\x00"
        struct.pack_into("<I", buf, bucket_off, node_off)
        bucket_off += 4

        struct.pack_into("<2I", buf, node_off, 0, len(key_bytes))
        buf[node_off + 8 : node_off + 8 + len(key_bytes)] = key_bytes
        struct.pack_into("<3I", buf, node_off + 8 + len(key_bytes), 4, 4, val_off)
        struct.pack_into("<I", buf, val_off, val)

        node_off += (8 + len(key_bytes) + 12 + 3) & ~3
        val_off += 4

    checksum = sum(buf[16 : patches.CONFIG_SIZE]) & 0xFFFFFFFF
    if corrupt_checksum:
        checksum ^= 0x1
    struct.pack_into("<4I", buf, 0, 0x43464731, checksum, len(values), 0)
    return bytes(buf)


def _build_synthetic_superblock(*, patched: bool = False, offset: int = 0x100) -> bytearray:
    """Build a bytearray containing exact stock or patched desktop.apm words at offset."""
    max_end = max(
        offset + (vma - 0x47C00000 + 0x80) + 4 for vma, _, _, _ in patches.DESKTOP_PATCHES
    )
    sb = bytearray(max_end + 64)
    for vma, orig_word, new_word, _ in patches.DESKTOP_PATCHES:
        foff = vma - 0x47C00000 + 0x80
        struct.pack_into("<I", sb, offset + foff, new_word if patched else orig_word)
    return sb


def _make_fake_dev() -> ActionsDeviceInfo:
    return ActionsDeviceInfo(
        vid=0x10D6,
        pid=0x10D6,
        bus=1,
        address=2,
        speed="480",
        usb_path="/dev/bus/usb/001/002",
        backend="linux",
    )


class _FakeUsbTransport:
    def __init__(self, handler):
        self._handler = handler
        self._pending = b""
        self.sent: list[bytes] = []

    def open(self):
        return self

    def close(self):
        return None

    def bulk_out(self, data: bytes, timeout_ms: int = 3000) -> int:
        self.sent.append(data)
        self._pending = self._handler(data)
        return len(data)

    def bulk_in(self, length: int = 512, timeout_ms: int = 3000) -> bytes:
        chunk = self._pending[:length]
        self._pending = self._pending[length:]
        return chunk


def _make_response(seq: int, rc: int = 0, data: bytes = b"", dlen: int | None = None) -> bytes:
    actual_dlen = len(data) if dlen is None else dlen
    hdr = struct.pack(
        "<8I",
        nand_client.RSP_MAGIC,
        seq,
        rc & 0xFFFFFFFF,
        actual_dlen,
        0,
        0,
        0,
        0,
    )
    return hdr + data


class TestPatches(unittest.TestCase):
    def _stock_values(self) -> dict[str, int]:
        return {
            "usb_show_card_disk": 1,
            "usb_show_u_disk": 0,
            "CFG_PHOTO_PLAY_INTERVAL": 3000,
            "photo_slide_interval": 3,
        }

    def test_config_patch_and_idempotency(self) -> None:
        orig = _build_synthetic_config(self._stock_values())
        patched, changed = patches.patch_config_bin(orig, slide_interval_sec=6)
        self.assertTrue(changed)

        hdr, calc_sum, entries = patches.parse_config_entries(patched)
        self.assertEqual(hdr[1], calc_sum)
        self.assertEqual(struct.unpack_from("<I", patched, entries["usb_show_card_disk"]["voff"])[0], 0)
        self.assertEqual(struct.unpack_from("<I", patched, entries["usb_show_u_disk"]["voff"])[0], 1)
        self.assertEqual(struct.unpack_from("<I", patched, entries["CFG_PHOTO_PLAY_INTERVAL"]["voff"])[0], 6000)
        self.assertEqual(struct.unpack_from("<I", patched, entries["photo_slide_interval"]["voff"])[0], 6)

        patched_again, changed_again = patches.patch_config_bin(patched, slide_interval_sec=6)
        self.assertFalse(changed_again)
        self.assertEqual(patched_again, patched)

    def test_config_rejects_bad_checksum(self) -> None:
        bad = _build_synthetic_config(self._stock_values(), corrupt_checksum=True)
        with self.assertRaises(ValueError):
            patches.patch_config_bin(bad, slide_interval_sec=6)

    def test_config_rejects_missing_key(self) -> None:
        vals = self._stock_values()
        del vals["usb_show_u_disk"]
        cfg = _build_synthetic_config(vals)
        with self.assertRaises(ValueError):
            patches.patch_config_bin(cfg, slide_interval_sec=6)

    def test_config_rejects_invalid_slide_interval(self) -> None:
        orig = _build_synthetic_config(self._stock_values())
        for bad_val in (0, -1, 3601, True, False, 10**8):
            with self.subTest(slide_interval=bad_val):
                with self.assertRaises(ValueError):
                    patches.patch_config_bin(orig, slide_interval_sec=bad_val)

    def test_desktop_apm_patch_idempotency_and_guards(self) -> None:
        offset = 0x200
        sb = _build_synthetic_superblock(patched=False, offset=offset)
        self.assertTrue(patches.patch_desktop_apm_in_superblock(sb, offset))
        self.assertFalse(patches.patch_desktop_apm_in_superblock(sb, offset))

        # Verify patched words match exact expected table
        for vma, _orig_word, new_word, _ in patches.DESKTOP_PATCHES:
            foff = vma - 0x47C00000 + 0x80
            self.assertEqual(struct.unpack_from("<I", sb, offset + foff)[0], new_word)

        # Unfamiliar firmware word must raise
        unknown = _build_synthetic_superblock(patched=False, offset=offset)
        first_vma = patches.DESKTOP_PATCHES[0][0]
        struct.pack_into("<I", unknown, offset + (first_vma - 0x47C00000 + 0x80), 0xDEADBEEF)
        with self.assertRaises(ValueError):
            patches.patch_desktop_apm_in_superblock(unknown, offset)

        # Out-of-bounds offsets must raise
        with self.assertRaises(ValueError):
            patches.patch_desktop_apm_in_superblock(sb, -1)
        with self.assertRaises(ValueError):
            patches.patch_desktop_apm_in_superblock(bytearray(16), 0)


class TestAdfuPayload(unittest.TestCase):
    def test_bundled_payload_integrity(self) -> None:
        self.assertTrue(adfu.PAYLOAD_PATH.is_file())
        data = adfu.PAYLOAD_PATH.read_bytes()
        self.assertEqual(len(data) % 512, 0)
        self.assertEqual(len(data), 4608)
        self.assertEqual(hashlib.sha256(data).hexdigest(), adfu.EXPECTED_PAYLOAD_SHA256)

    def test_upload_sram_payload_rejects_tampered_before_usb(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tampered = pathlib.Path(td) / "tampered.bin"
            tampered.write_bytes(b"\xAA" * 512)
            with mock.patch("kagami_unlock.adfu.UsbTransport") as mock_usb:
                with self.assertRaisesRegex(adfu.AdfuError, "SHA-256 mismatch"):
                    adfu.upload_sram_payload(
                        _make_fake_dev(),
                        payload_path=tampered,
                        expected_sha256=adfu.EXPECTED_PAYLOAD_SHA256,
                    )
                mock_usb.assert_not_called()

    def test_upload_sram_payload_pins_default_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_payload = pathlib.Path(td) / "fake.bin"
            fake_payload.write_bytes(b"\x00" * 512)
            with (
                mock.patch.object(adfu, "PAYLOAD_PATH", fake_payload),
                mock.patch("kagami_unlock.adfu.UsbTransport") as mock_usb,
            ):
                with self.assertRaisesRegex(adfu.AdfuError, "SHA-256 mismatch"):
                    adfu.upload_sram_payload(_make_fake_dev())
                mock_usb.assert_not_called()


class TestNandClient(unittest.TestCase):
    def test_read_id_and_verify_nand_chip_protocol_args(self) -> None:
        calls: list[tuple[int, int, int, int, int]] = []

        def handler(pkt: bytes) -> bytes:
            _magic, op, arg0, arg1, arg2, _arg3, _arg4, seq = struct.unpack("<8I", pkt[:32])
            calls.append((op, arg0, arg1, arg2, seq))
            if op == nand_client.OP_READ_ID and arg0 == 0x00:
                return _make_response(seq, 0, nand_client.EXPECTED_JEDEC_PREFIX + b"\x00\x00\x00")
            if op == nand_client.OP_READ_ID and arg0 == 0x20:
                return _make_response(seq, 0, b"ONFI")
            raise AssertionError(f"Unexpected command: op={op} arg0={arg0} arg1={arg1}")

        client = nand_client.NandClient(_make_fake_dev())
        client._usb = _FakeUsbTransport(handler)  # type: ignore[assignment]

        jedec, onfi = client.verify_nand_chip()
        self.assertTrue(jedec.startswith(nand_client.EXPECTED_JEDEC_PREFIX))
        self.assertEqual(onfi, b"ONFI")
        self.assertEqual(
            calls,
            [
                (nand_client.OP_READ_ID, 0x00, 8, 0, 1),
                (nand_client.OP_READ_ID, 0x20, 4, 0, 2),
            ],
        )

    def test_read_id_rejects_invalid_length(self) -> None:
        client = nand_client.NandClient(_make_fake_dev())
        for bad_len in (0, -1, 65):
            with self.subTest(length=bad_len):
                with self.assertRaises(ValueError):
                    client.read_id(0x00, length=bad_len)

    def test_cmd_rejects_oversized_dlen_and_truncation(self) -> None:
        client = nand_client.NandClient(_make_fake_dev())
        client._usb = _FakeUsbTransport(  # type: ignore[assignment]
            lambda pkt: _make_response(struct.unpack("<8I", pkt[:32])[7], 0, b"", dlen=2017)
        )
        with self.assertRaisesRegex(RuntimeError, "Invalid response dlen"):
            client.cmd(nand_client.OP_PING)

        client2 = nand_client.NandClient(_make_fake_dev())
        client2._usb = _FakeUsbTransport(  # type: ignore[assignment]
            lambda pkt: _make_response(struct.unpack("<8I", pkt[:32])[7], 0, b"ab", dlen=16)
        )
        with self.assertRaisesRegex(RuntimeError, "Truncated bulk-IN payload"):
            client2.cmd(nand_client.OP_PING)

    def test_block_and_length_guards(self) -> None:
        client = nand_client.NandClient(_make_fake_dev())
        for bad_blk in (-1, 0, 47, 2048, 5000):
            with self.subTest(erase_blk=bad_blk):
                with self.assertRaises(ValueError):
                    client.erase_block(bad_blk)

        valid_page = b"\x00" * 8192
        for bad_row in (-1, 0, 47 * 256, 2048 * 256):
            with self.subTest(program_row=bad_row):
                with self.assertRaises(ValueError):
                    client.program_page(bad_row, valid_page, 1, 2)

        with self.assertRaises(ValueError):
            client.program_page(48 * 256, b"\x00" * 100, 1, 2)

        with self.assertRaises(ValueError):
            client._load_sector_buf(b"\x00" * 512)


class TestBackupRestoreAndCli(unittest.TestCase):
    def _sample_dump(self, blk: int = 100, pages: int = 2) -> ftl.BlockDump:
        return ftl.BlockDump(
            blk=blk,
            pages=[bytes([i]) * ftl.PAGE_SIZE for i in range(pages)],
            udata=[(0x01020300 + i, 0xAABBCC00 + i) for i in range(pages)],
        )

    def test_save_and_validate_backup_roundtrip_and_no_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = pathlib.Path(td) / "backup"
            dumps = {100: self._sample_dump(100, 2)}
            cli._save_backup(bdir, dumps, {"jedec": "2c44444ba9000000"})

            manifest, blocks, has_all_hashes = cli._load_and_validate_backup(bdir)
            self.assertTrue(has_all_hashes)
            self.assertEqual(manifest["jedec"], "2c44444ba9000000")
            self.assertEqual(len(blocks), 1)
            blk, pages, udata = blocks[0]
            self.assertEqual(blk, 100)
            self.assertEqual(pages, dumps[100].pages)
            self.assertEqual(udata, dumps[100].udata)

            expected_sha = hashlib.sha256(b"".join(dumps[100].pages)).hexdigest()
            self.assertEqual(manifest["blocks"]["100"]["sha256"], expected_sha)

            with self.assertRaises(FileExistsError):
                cli._save_backup(bdir, dumps, {"jedec": "2c44444ba9000000"})

    def test_validate_backup_rejects_traversal_and_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = pathlib.Path(td) / "backup"
            dumps = {100: self._sample_dump(100, 1)}
            cli._save_backup(bdir, dumps, {"jedec": "2c44444ba9000000"})
            manifest_path = bdir / "backup_manifest.json"
            base_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

            # Path traversal via ../
            evil = pathlib.Path(td) / "evil.bin"
            evil.write_bytes(b"\x00" * ftl.PAGE_SIZE)
            m = json.loads(json.dumps(base_manifest))
            m["blocks"]["100"]["file"] = "../evil.bin"
            manifest_path.write_text(json.dumps(m), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "escapes directory"):
                cli._load_and_validate_backup(bdir)

            # Absolute path traversal
            m = json.loads(json.dumps(base_manifest))
            m["blocks"]["100"]["file"] = "/etc/passwd"
            manifest_path.write_text(json.dumps(m), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "escapes directory"):
                cli._load_and_validate_backup(bdir)

            # Protected / out-of-range blocks
            for bad_blk in ("10", "47", "2048"):
                m = {"jedec": "2c44444ba9000000", "blocks": {bad_blk: base_manifest["blocks"]["100"]}}
                manifest_path.write_text(json.dumps(m), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "out-of-range/protected block"):
                    cli._load_and_validate_backup(bdir)

            # Wrong udata length
            m = json.loads(json.dumps(base_manifest))
            m["blocks"]["100"]["udata"] = []
            manifest_path.write_text(json.dumps(m), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Invalid udata array"):
                cli._load_and_validate_backup(bdir)

            # Wrong file size
            (bdir / "blk_100.bin").write_bytes(b"\x00" * 10)
            manifest_path.write_text(json.dumps(base_manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Size mismatch"):
                cli._load_and_validate_backup(bdir)

            # SHA-256 mismatch with valid size
            (bdir / "blk_100.bin").write_bytes(b"\xFF" * ftl.PAGE_SIZE)
            manifest_path.write_text(json.dumps(base_manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                cli._load_and_validate_backup(bdir)

    def test_cmd_restore_rejects_jedec_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = pathlib.Path(td) / "backup"
            cli._save_backup(bdir, {100: self._sample_dump(100, 1)}, {"jedec": "2c44444ba9000000"})

            fake_client = mock.MagicMock()
            fake_client.__enter__.return_value = fake_client
            fake_client.__exit__.return_value = False
            fake_client.verify_nand_chip.return_value = (bytes.fromhex("2c44444ba9112233"), b"ONFI")

            args = argparse.Namespace(backup_dir=str(bdir), timeout=5.0)
            with (
                mock.patch("kagami_unlock.cli.wait_for_adfu", return_value=_make_fake_dev()),
                mock.patch("kagami_unlock.cli.upload_sram_payload"),
                mock.patch("kagami_unlock.cli.NandClient", return_value=fake_client),
            ):
                with self.assertRaisesRegex(RuntimeError, "JEDEC ID"):
                    cli.cmd_restore(args)

    def test_cli_parser_rejects_invalid_args(self) -> None:
        for bad_args in (
            ["unlock", "--slide-interval", "0"],
            ["unlock", "--slide-interval", "3601"],
            ["unlock", "--timeout", "0"],
            ["unlock", "--timeout", "nan"],
            ["unlock", "--timeout", "inf"],
            ["backup", "--timeout", "-5"],
            ["restore", "some_dir", "--timeout", "0"],
        ):
            with self.subTest(args=bad_args):
                with self.assertRaises(SystemExit) as ctx:
                    cli.main(bad_args)
                self.assertNotEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
