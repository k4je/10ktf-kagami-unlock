"""Command-line interface for 10ktf-kagami-unlock."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import os
import pathlib
import sys
import time
from typing import Dict, List, Tuple

from . import __version__
from .adfu import upload_sram_payload, wait_for_adfu
from .ftl import MIN_SAFE_BLOCK, PAGE_SIZE, PAGES_PER_BLOCK, TOTAL_BLOCKS, BlockDump, discover_ftl
from .nand_client import NandClient
from .patches import (
    MAX_SLIDE_INTERVAL_SEC,
    MIN_SLIDE_INTERVAL_SEC,
    patch_config_bin,
    patch_desktop_apm_in_superblock,
)
from .usb_transport import PID_ADFU, PID_NORMAL, find_actions_devices


def _atomic_write_bytes(path: pathlib.Path, data: bytes) -> None:
    tmp_path = path.parent / f".{path.name}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _save_backup(backup_dir: pathlib.Path, dumps: Dict[int, BlockDump], meta: dict) -> None:
    if backup_dir.exists() and any(backup_dir.iterdir()):
        raise FileExistsError(f"Refusing to overwrite non-empty backup directory: {backup_dir}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    manifest = dict(meta)
    manifest["blocks"] = {}
    for blk, dump in sorted(dumps.items()):
        bin_name = f"blk_{blk}.bin"
        raw_bytes = b"".join(dump.pages)
        _atomic_write_bytes(backup_dir / bin_name, raw_bytes)
        manifest["blocks"][str(blk)] = {
            "file": bin_name,
            "num_pages": len(dump.pages),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "udata": [[u0, u1] for (u0, u1) in dump.udata],
        }
    _atomic_write_bytes(
        backup_dir / "backup_manifest.json",
        (json.dumps(manifest, indent=2) + "\n").encode("utf-8"),
    )


def _load_and_validate_backup(
    backup_dir: pathlib.Path,
) -> Tuple[dict, List[Tuple[int, List[bytes], List[Tuple[int, int]]]], bool]:
    resolved_dir = backup_dir.resolve()
    manifest_path = (resolved_dir / "backup_manifest.json").resolve()
    if not manifest_path.is_relative_to(resolved_dir) or not manifest_path.is_file():
        raise FileNotFoundError(f"Backup manifest not found: {backup_dir / 'backup_manifest.json'}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("Invalid backup_manifest.json: root must be a JSON object")

    blocks = manifest.get("blocks")
    if not isinstance(blocks, dict) or not blocks:
        raise ValueError("Invalid backup_manifest.json: 'blocks' must be a non-empty object")

    validated_blocks: List[Tuple[int, List[bytes], List[Tuple[int, int]]]] = []
    has_all_hashes = True

    def _parse_blk_key(key: str) -> int:
        try:
            return int(key)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid block key in manifest: {key!r}") from exc

    for blk_str, info in sorted(blocks.items(), key=lambda kv: _parse_blk_key(kv[0])):
        blk = _parse_blk_key(blk_str)
        if not (MIN_SAFE_BLOCK <= blk < TOTAL_BLOCKS):
            raise ValueError(
                f"Refusing backup with out-of-range/protected block {blk} "
                f"(must be {MIN_SAFE_BLOCK}..{TOTAL_BLOCKS - 1})"
            )
        if not isinstance(info, dict):
            raise ValueError(f"Invalid metadata entry for block {blk}")

        file_name = info.get("file")
        if not isinstance(file_name, str) or not file_name:
            raise ValueError(f"Missing or invalid file name for block {blk}")

        block_path = (resolved_dir / file_name).resolve()
        if (
            not block_path.is_relative_to(resolved_dir)
            or block_path == resolved_dir
            or not block_path.is_file()
        ):
            raise ValueError(f"Backup file path escapes directory or is missing for block {blk}: {file_name}")

        num_pages = info.get("num_pages")
        if (
            isinstance(num_pages, bool)
            or not isinstance(num_pages, int)
            or not (1 <= num_pages <= PAGES_PER_BLOCK)
        ):
            raise ValueError(
                f"Invalid num_pages for block {blk}: {num_pages!r} (must be 1..{PAGES_PER_BLOCK})"
            )

        raw = block_path.read_bytes()
        expected_len = num_pages * PAGE_SIZE
        if len(raw) != expected_len:
            raise ValueError(
                f"Size mismatch for block {blk} ({file_name}): got {len(raw)} bytes, expected {expected_len}"
            )

        if "sha256" in info:
            expected_sha = info["sha256"]
            if not isinstance(expected_sha, str):
                raise ValueError(f"Invalid sha256 value for block {blk}: {expected_sha!r}")
            actual_sha = hashlib.sha256(raw).hexdigest()
            if actual_sha != expected_sha.lower():
                raise ValueError(
                    f"SHA-256 mismatch for block {blk} ({file_name}): "
                    f"got {actual_sha}, expected {expected_sha.lower()}"
                )
        else:
            has_all_hashes = False

        udata_raw = info.get("udata")
        if not isinstance(udata_raw, list) or len(udata_raw) != num_pages:
            raise ValueError(
                f"Invalid udata array for block {blk}: expected list of length {num_pages}"
            )

        udata: List[Tuple[int, int]] = []
        for idx, pair in enumerate(udata_raw):
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValueError(f"Invalid udata entry for block {blk} page {idx}: {pair!r}")
            u0, u1 = pair
            if (
                isinstance(u0, bool)
                or not isinstance(u0, int)
                or not (0 <= u0 <= 0xFFFFFFFF)
                or isinstance(u1, bool)
                or not isinstance(u1, int)
                or not (0 <= u1 <= 0xFFFFFFFF)
            ):
                raise ValueError(f"Out-of-range udata value for block {blk} page {idx}: {pair!r}")
            udata.append((u0, u1))

        pages = [raw[i * PAGE_SIZE : (i + 1) * PAGE_SIZE] for i in range(num_pages)]
        validated_blocks.append((blk, pages, udata))

    return manifest, validated_blocks, has_all_hashes


def _run_unused_block_selftest(c: NandClient, test_blk: int, sample_page: bytes, sample_u0: int, sample_u1: int) -> None:
    print(f"\n=== Non-Destructive Write/ECC/UDATA Self-Test on Unused Block {test_blk} ===", flush=True)
    row = test_blk * PAGES_PER_BLOCK
    st_e = c.erase_block(test_blk)
    pre = c.read_raw_page(row, 64)
    if not all(b == 0xFF for b in pre):
        raise RuntimeError(f"Self-test block {test_blk} did not erase cleanly!")
    st_p = c.program_page(row, sample_page, sample_u0, sample_u1)
    rb_data, rb_ecc, rb_u0, rb_u1 = c.read_page_verified(row)
    if rb_data != sample_page or any(e == 0x3F for e in rb_ecc) or max(rb_ecc) > 4:
        raise RuntimeError(f"Self-test readback/ECC failed on blk {test_blk}: ecc={rb_ecc}")
    if rb_u0[0] != sample_u0 or rb_u1[0] != sample_u1:
        raise RuntimeError(f"Self-test UDATA mismatch on blk {test_blk}")
    st_c = c.erase_block(test_blk)
    post = c.read_raw_page(row, 64)
    if not all(b == 0xFF for b in post):
        raise RuntimeError(f"Self-test cleanup erase failed on blk {test_blk}")
    print(
        f"  Self-test PASSED (erase=0x{st_e:02x}, prog=0x{st_p:02x}, max_ecc={max(rb_ecc)}, cleaned=0x{st_c:02x}).",
        flush=True,
    )


def _program_and_verify_block(
    c: NandClient, blk: int, pages: List[bytes], udata: List[Tuple[int, int]]
) -> None:
    if not (MIN_SAFE_BLOCK <= blk < TOTAL_BLOCKS):
        raise ValueError(
            f"Refusing to program out-of-range/protected block {blk} "
            f"(must be {MIN_SAFE_BLOCK}..{TOTAL_BLOCKS - 1})"
        )
    if not (1 <= len(pages) <= PAGES_PER_BLOCK):
        raise ValueError(f"Invalid page count for blk {blk}: {len(pages)}")
    if len(pages) != len(udata):
        raise ValueError(f"Page/UDATA count mismatch for blk {blk}: {len(pages)} != {len(udata)}")
    t0 = time.monotonic()
    base_row = blk * PAGES_PER_BLOCK
    st_e = c.erase_block(blk)
    for pg, (page_bytes, (u0, u1)) in enumerate(zip(pages, udata)):
        c.program_page(base_row + pg, page_bytes, u0, u1)

    max_ecc = 0
    for pg, (expected, (u0, u1)) in enumerate(zip(pages, udata)):
        rb_data, rb_ecc, rb_u0, rb_u1 = c.read_page_verified(base_row + pg)
        if rb_data != expected:
            raise RuntimeError(f"Verification mismatch on blk {blk} pg {pg}!")
        if any(e == 0x3F for e in rb_ecc):
            raise RuntimeError(f"Uncorrectable ECC on blk {blk} pg {pg}: {rb_ecc}")
        if rb_u0[0] != u0 or rb_u1[0] != u1:
            raise RuntimeError(f"UDATA mismatch on blk {blk} pg {pg}!")
        max_ecc = max(max_ecc, max(rb_ecc))

    if len(pages) < PAGES_PER_BLOCK:
        tail = c.read_raw_page(base_row + len(pages), 1024)
        if not all(b == 0xFF for b in tail):
            raise RuntimeError(f"Trailing page {len(pages)} on blk {blk} is not erased!")

    print(
        f"  VERIFIED blk {blk}: {len(pages)}/{len(pages)} pages OK "
        f"(erase=0x{st_e:02x}, max_ecc={max_ecc}/40, {time.monotonic() - t0:.2f}s)",
        flush=True,
    )


def cmd_status(_args: argparse.Namespace) -> int:
    devs = find_actions_devices()
    if not devs:
        print("No Actions/Kagami USB device detected (10d6:1101 or 10d6:10d6).")
        return 1
    for d in devs:
        mode = (
            "Normal / Mass Storage"
            if d.pid == PID_NORMAL
            else "ADFU Boot ROM"
            if d.pid == PID_ADFU
            else "Unknown"
        )
        print(f"Found {d.vid_pid} ({mode}) at {d.usb_path} [speed={d.speed}, backend={d.backend}]")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    dev = wait_for_adfu(poll_timeout_s=args.timeout)
    print(f"Uploading SRAM probe payload to {dev.usb_path}...", flush=True)
    upload_sram_payload(dev)

    with NandClient(dev) as c:
        c.ping()
        jedec, _ = c.verify_nand_chip()
        print(f"Verified NAND: SpecTek/Micron PFE13 (JEDEC {jedec[:5].hex()})", flush=True)
        ftl = discover_ftl(c, verbose=True)

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = pathlib.Path(args.output or f"kagami_backups/{ts}")
        all_dumps = {**ftl.diskc_dumps, **ftl.diska_dumps}
        _save_backup(
            out_dir,
            all_dumps,
            {
                "created_at": ts,
                "jedec": jedec.hex(),
                "diskc_pair": list(ftl.diskc_pair),
                "diska_pair": list(ftl.diska_pair),
            },
        )
        print(f"\nRead-only backup complete! Saved to: {out_dir.resolve()}", flush=True)
        if args.reboot:
            print("Rebooting Kagami into normal mode...", flush=True)
            c.wdt_reboot()
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    dev = wait_for_adfu(poll_timeout_s=args.timeout)
    print(f"Uploading SRAM payload to {dev.usb_path}...", flush=True)
    upload_sram_payload(dev)

    with NandClient(dev) as c:
        c.ping()
        jedec, _ = c.verify_nand_chip()
        print(f"Verified NAND: SpecTek/Micron PFE13 (JEDEC {jedec[:5].hex()})", flush=True)
        ftl = discover_ftl(c, verbose=True)

        # 1. Mandatory local backup before ANY writes
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_dir = pathlib.Path(args.backup_dir or f"kagami_backups/{ts}")
        all_dumps = {**ftl.diskc_dumps, **ftl.diska_dumps}
        _save_backup(
            backup_dir,
            all_dumps,
            {
                "created_at": ts,
                "jedec": jedec.hex(),
                "diskc_pair": list(ftl.diskc_pair),
                "diska_pair": list(ftl.diska_pair),
            },
        )
        print(f"\nSaved mandatory pre-patch backup to: {backup_dir.resolve()}", flush=True)

        # 2. Prepare CONFIG.BIN patch (LBN 0x07)
        ce_blk, co_blk = ftl.diskc_pair
        de, do = ftl.diskc_dumps[ce_blk], ftl.diskc_dumps[co_blk]
        orig_cfg = (
            de.pages[ftl.cfg_pg0]
            + do.pages[ftl.cfg_pg0]
            + de.pages[ftl.cfg_pg1]
            + do.pages[ftl.cfg_pg1][:0x1800]
        )
        patched_cfg, cfg_changed = patch_config_bin(orig_cfg, slide_interval_sec=args.slide_interval)
        new_de_pages = list(de.pages)
        new_do_pages = list(do.pages)
        if cfg_changed:
            new_de_pages[ftl.cfg_pg0] = patched_cfg[0x0000:0x2000]
            new_do_pages[ftl.cfg_pg0] = patched_cfg[0x2000:0x4000]
            new_de_pages[ftl.cfg_pg1] = patched_cfg[0x4000:0x6000]
            new_do_pages[ftl.cfg_pg1] = patched_cfg[0x6000:0x7800] + do.pages[ftl.cfg_pg1][0x1800:]

        # 3. Prepare desktop.apm patch (LBN 0x08)
        ae_blk, ao_blk = ftl.diska_pair
        ae, ao = ftl.diska_dumps[ae_blk], ftl.diska_dumps[ao_blk]
        max_pg = max(len(ae.pages), len(ao.pages))
        sb_diska = bytearray(max_pg * 2 * PAGE_SIZE)
        for pg in range(max_pg):
            if pg < len(ae.pages):
                sb_diska[(pg * 2) * PAGE_SIZE : (pg * 2 + 1) * PAGE_SIZE] = ae.pages[pg]
            if pg < len(ao.pages):
                sb_diska[(pg * 2 + 1) * PAGE_SIZE : (pg * 2 + 2) * PAGE_SIZE] = ao.pages[pg]

        desk_changed = patch_desktop_apm_in_superblock(sb_diska, ftl.desktop_sb_offset)

        new_ae_pages = [bytes(sb_diska[(pg * 2) * PAGE_SIZE : (pg * 2 + 1) * PAGE_SIZE]) for pg in range(len(ae.pages))]
        new_ao_pages = [bytes(sb_diska[(pg * 2 + 1) * PAGE_SIZE : (pg * 2 + 2) * PAGE_SIZE]) for pg in range(len(ao.pages))]

        blocks_to_write: List[Tuple[int, List[bytes], List[Tuple[int, int]]]] = []
        if cfg_changed:
            if new_de_pages != de.pages:
                blocks_to_write.append((ce_blk, new_de_pages, de.udata))
            if new_do_pages != do.pages:
                blocks_to_write.append((co_blk, new_do_pages, do.udata))
        if desk_changed:
            if new_ae_pages != ae.pages:
                blocks_to_write.append((ae_blk, new_ae_pages, ae.udata))
            if new_ao_pages != ao.pages:
                blocks_to_write.append((ao_blk, new_ao_pages, ao.udata))

        if not blocks_to_write:
            print("\nKagami is already unlocked with these exact settings! No NAND writes needed.", flush=True)
            c.wdt_reboot()
            return 0

        # 4. Mandatory non-destructive write self-test on unused block
        _run_unused_block_selftest(c, ftl.test_blk, de.pages[ftl.cfg_pg0], de.udata[ftl.cfg_pg0][0], de.udata[ftl.cfg_pg0][1])

        # 5. Program and verify all modified blocks BEFORE rebooting
        print(f"\n=== Applying Patches ({len(blocks_to_write)} NAND block(s)) ===", flush=True)
        for blk, pages, udata in blocks_to_write:
            _program_and_verify_block(c, blk, pages, udata)

        print("\nAll patches verified 100%! Rebooting Kagami into unlocked firmware...", flush=True)
        c.wdt_reboot()
        print("Done! Your Kagami should mount as a 3.66 GiB FAT32 drive ('MediaPlayer') in ~8 seconds.")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    backup_dir = pathlib.Path(args.backup_dir)
    try:
        manifest, validated_blocks, has_all_hashes = _load_and_validate_backup(backup_dir)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(str(exc)) from exc

    if not has_all_hashes:
        print(
            "Warning: this backup manifest does not include SHA-256 hashes (legacy format).",
            flush=True,
        )

    dev = wait_for_adfu(poll_timeout_s=args.timeout)
    print(f"Uploading SRAM payload to {dev.usb_path}...", flush=True)
    upload_sram_payload(dev)

    with NandClient(dev) as c:
        c.ping()
        jedec, _ = c.verify_nand_chip()
        manifest_jedec = manifest.get("jedec")
        if manifest_jedec is not None and str(manifest_jedec).lower() != jedec.hex().lower():
            raise RuntimeError(
                f"Backup JEDEC ID ({manifest_jedec}) does not match connected NAND "
                f"({jedec.hex()})! Refusing to restore."
            )
        print(f"\n=== Restoring Backup from {backup_dir.resolve()} ===", flush=True)
        for blk, pages, udata in validated_blocks:
            _program_and_verify_block(c, blk, pages, udata)

        print("\nRestore verified 100%! Rebooting Kagami...", flush=True)
        c.wdt_reboot()
    return 0


def _positive_timeout(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid timeout: {value!r}") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError(f"Timeout must be a positive finite number, got {value!r}")
    return parsed


def _slide_interval_arg(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid slide interval: {value!r}") from exc
    if not (MIN_SLIDE_INTERVAL_SEC <= parsed <= MAX_SLIDE_INTERVAL_SEC):
        raise argparse.ArgumentTypeError(
            f"Slide interval must be between {MIN_SLIDE_INTERVAL_SEC} and "
            f"{MAX_SLIDE_INTERVAL_SEC} seconds, got {parsed}"
        )
    return parsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kagami-unlock",
        description="Safe plug-and-play USB Mass Storage unlocker for the 10KTF Kagami.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Check connected Kagami USB state")
    p_status.set_defaults(func=cmd_status)

    p_backup = sub.add_parser("backup", help="Read-only backup of /mnt/diskc and /mnt/diska NAND blocks")
    p_backup.add_argument("-o", "--output", help="Output backup directory (default: kagami_backups/<timestamp>)")
    p_backup.add_argument("--timeout", type=_positive_timeout, default=60.0, help="Seconds to wait for Kagami USB")
    p_backup.add_argument("--reboot", action="store_true", help="Reboot back to normal mode after backup")
    p_backup.set_defaults(func=cmd_backup)

    p_unlock = sub.add_parser("unlock", help="Back up, self-test, unlock USB Mass Storage + fix desktop.apm, and reboot")
    p_unlock.add_argument(
        "--slide-interval",
        type=_slide_interval_arg,
        default=6,
        help=f"Photo slideshow interval in seconds ({MIN_SLIDE_INTERVAL_SEC}..{MAX_SLIDE_INTERVAL_SEC}, default: 6)",
    )
    p_unlock.add_argument("--backup-dir", help="Directory to store mandatory pre-patch backup")
    p_unlock.add_argument("--timeout", type=_positive_timeout, default=60.0, help="Seconds to wait for Kagami USB")
    p_unlock.set_defaults(func=cmd_unlock)

    p_restore = sub.add_parser("restore", help="Restore original NAND blocks from a previous backup directory")
    p_restore.add_argument("backup_dir", help="Path to backup directory containing backup_manifest.json")
    p_restore.add_argument("--timeout", type=_positive_timeout, default=60.0, help="Seconds to wait for Kagami USB")
    p_restore.set_defaults(func=cmd_restore)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
