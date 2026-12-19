#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "pyelftools",
#   "jefferson",
# ]
# ///
"""
Portable firmware reverse-engineering workspace setup script for Realtek switch
(RTL838x/maple, RTL839x/cypress, RTL930x/longan, RTL931x/mango) and generic
embedded Linux firmware images.

Supports two benchmark-validated modes:
  - fast: Unpacks firmware + builds lightweight text indexes (symbols/strings/sections)
          and copies fw_query.py (~9s setup, zero JVM, works out-of-the-box on x86_64
          and ARM64 / Raspberry Pi OS).
  - full: Everything in fast mode plus Ghidra headless analysis and pre-decompiled C +
          TSV xref export for instant, zero-JVM `fw_query.py decompile` & `xrefs`.
  - auto: Picks `full` if Ghidra + JDK 25+ are present on x86_64 with >= 4 GiB RAM
          (or if decompiler binary exists for host arch), otherwise `fast`.
"""

from __future__ import annotations

import argparse
import bz2
import lzma
import os
import platform
import re
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
import zlib
from collections import Counter
from pathlib import Path
from typing import List, Tuple

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

SKILL_DIR = Path(__file__).resolve().parent.parent
DEFAULT_TOOLS_ROOT = SKILL_DIR.parents[1]
DEFAULT_CACHE = Path(
    os.environ.get("RTK_RE_TOOLS_DIR")
    or os.environ.get("RTL930X_RE_TOOLS_DIR")
    or (Path.home() / ".local" / "opt" / "fw-re")
)

GHIDRA_VERSION = "12.2"
GHIDRA_TAG = "Ghidra_12.2_build"
GHIDRA_ZIP = "ghidra_12.2_PUBLIC_20261016.zip"
R2_VERSION = "6.2.6"
DEFAULT_REF_SDK_URL = "https://github.com/ddejean/dms-1250-oss-release.git"
REF_SDK_SPARSE_PATH = "sdk/sdk_rtk_switch/rtk-sdk"
REF_SDK_SCHEMA_VERSION = "2"

UIMAGE_MAGICS = (0x93000000, 0x93100000, 0x83900000, 0x83800000, 0x27051956)
UIMAGE_COMP_MAP = {0: "None", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo"}
UIMAGE_MAGIC_FAMILY = {
    0x83800000: "maple",
    0x83900000: "cypress",
    0x93000000: "longan",
    0x93100000: "mango",
}

GENERIC_BIN_EXCLUDE = {
    "busybox", "lighttpd", "dropbear", "sshd", "openssl", "iptables", "ebtables",
    "tcpdump", "strace", "gdbserver", "gdb", "lua", "perl", "bash", "dash", "ash",
    "sh", "curl", "wget", "ntpd", "dnsmasq", "udhcpc", "udhcpd", "pppd",
    "wpa_supplicant", "hostapd", "radvd", "tar", "gzip", "bzip2", "xz", "kmod",
    "insmod", "modprobe", "syslogd", "klogd", "crond", "init", "udevd",
}
GENERIC_BIN_EXCLUDE_PREFIXES = ("python", "php", "mtd", "flash_", "ubi", "mkfs", "fsck")
SWITCH_MARKERS = (
    b"rtk_", b"rtcore", b"rtdrv", b"ioal_", b"hwp_", b"dal_", b"swcore",
    b"/dev/", b"ioctl", b"poe", b"led", b"sfp", b"vlan", b"port",
)


def host_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    return m


def total_ram_mb() -> int:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // 1024
    except OSError:
        pass
    return 4096


def safe_join(base: Path, member_path: str) -> Path | None:
    rel = member_path.lstrip("/")
    if not rel or rel == ".":
        return base
    target = (base / rel).resolve()
    base_res = base.resolve()
    if target == base_res or base_res in target.parents:
        return target
    return None


def download_file(url: str, dest: Path) -> None:
    print(f"[*] Downloading {url} ...")
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "rtl930x-tools-setup"})
    with urllib.request.urlopen(req) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)


def find_java_25(cache: Path) -> Path | None:
    candidates = []
    if os.environ.get("JAVA_HOME"):
        candidates.append(Path(os.environ["JAVA_HOME"]) / "bin" / "java")
    candidates.extend([cache / "jdk25" / "bin" / "java", cache / "jdk" / "bin" / "java"])
    sys_java = shutil.which("java")
    if sys_java:
        candidates.append(Path(sys_java))
    for java in candidates:
        if not java.is_file():
            continue
        res = subprocess.run([str(java), "-version"], capture_output=True, text=True)
        out = (res.stdout + res.stderr).splitlines()
        if out:
            m = re.search(r'"(\d+)\.', out[0])
            if m and int(m.group(1)) >= 25:
                return java.resolve().parent.parent
    return None


def find_ghidra(cache: Path) -> Path | None:
    for env_key in ("GHIDRA_INSTALL_DIR", "GHIDRA_HOME"):
        if os.environ.get(env_key):
            p = Path(os.environ[env_key])
            if (p / "support" / "analyzeHeadless").is_file():
                return p
    cand = cache / "ghidra"
    if (cand / "support" / "analyzeHeadless").is_file():
        return cand
    return None


def ghidra_decompiler_exists(ghidra_dir: Path) -> bool:
    arch = host_arch()
    os_dir = {"x86_64": "linux_x86_64", "aarch64": "linux_arm_64"}.get(arch, "")
    if not os_dir:
        return False
    return (ghidra_dir / "Ghidra" / "Features" / "Decompiler" / "os" / os_dir / "decompile").is_file()


def install_radare2(cache: Path) -> None:
    arch = host_arch()
    if arch == "x86_64":
        deb_arch, r2g_arch = "amd64", "linux-x86-64"
    elif arch == "aarch64":
        deb_arch, r2g_arch = "arm64", "linux-arm-64"
    else:
        print(f"[!] No prebuilt radare2/r2ghidra configured for {arch}; skipping.")
        return

    r2_root = cache / "radare2"
    if (r2_root / "bin" / "r2").is_file():
        print(f"[+] radare2 already installed at {r2_root}")
        return
    if not shutil.which("dpkg-deb"):
        print("[!] dpkg-deb not found; install radare2 manually or use Debian/Ubuntu/Raspberry Pi OS.")
        return

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        deb = tdir / "radare2.deb"
        zpath = tdir / "r2ghidra.zip"
        download_file(f"https://github.com/radareorg/radare2/releases/download/{R2_VERSION}/radare2_{R2_VERSION}_{deb_arch}.deb", deb)
        download_file(f"https://github.com/radareorg/r2ghidra/releases/download/{R2_VERSION}/r2ghidra-{R2_VERSION}-{r2g_arch}.zip", zpath)

        r2_root.mkdir(parents=True, exist_ok=True)
        subprocess.run(["dpkg-deb", "-x", str(deb), str(r2_root)], check=True)
        plugins_dir = r2_root / "plugins"
        plugins_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(plugins_dir)

        user_plugins = Path.home() / ".local" / "share" / "radare2" / "plugins"
        user_plugins.mkdir(parents=True, exist_ok=True)
        so_src = plugins_dir / "plugins" / "core_ghidra.so"
        sleigh_src = plugins_dir / "plugins" / "r2ghidra_sleigh"
        if so_src.exists():
            dst = user_plugins / "core_ghidra.so"
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            dst.symlink_to(so_src)
        if sleigh_src.exists():
            dst = user_plugins / "r2ghidra_sleigh"
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            dst.symlink_to(sleigh_src)

        bin_dir = r2_root / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        for tool in ("radare2", "r2", "rabin2", "rasm2", "rafind2"):
            wrapper = bin_dir / tool
            wrapper.write_text(
                f"#!/bin/sh\n"
                f'export LD_LIBRARY_PATH="{r2_root}/usr/lib${{LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}}"\n'
                f'export R2_PREFIX="{r2_root}/usr"\n'
                f'export R2_MAGICPATH="{r2_root}/usr/share/radare2/{R2_VERSION}/magic"\n'
                f'exec "{r2_root}/usr/bin/{tool}" "$@"\n'
            )
            wrapper.chmod(0o755)
    print(f"[+] Installed radare2 {R2_VERSION} + r2ghidra to {r2_root}")


def install_ghidra_and_jdk(cache: Path) -> None:
    arch = host_arch()
    adopt_arch = {"x86_64": "x64", "aarch64": "aarch64"}.get(arch)
    if not adopt_arch:
        print(f"[!] Unsupported architecture for Temurin JDK 25 download: {arch}")
        return

    if not find_java_25(cache):
        jdk_dir = cache / "jdk25"
        with tempfile.TemporaryDirectory() as tmp:
            tgz = Path(tmp) / "jdk25.tar.gz"
            download_file(f"https://api.adoptium.net/v3/binary/latest/25/ga/linux/{adopt_arch}/jdk/hotspot/normal/eclipse", tgz)
            if jdk_dir.exists():
                shutil.rmtree(jdk_dir)
            jdk_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(["tar", "-xzf", str(tgz), "-C", str(jdk_dir), "--strip-components=1"], check=True)
        print(f"[+] Installed Temurin JDK 25 to {jdk_dir}")

    ghidra_dir = find_ghidra(cache)
    if not ghidra_dir:
        ghidra_dir = cache / "ghidra"
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "ghidra.zip"
            download_file(
                f"https://github.com/NationalSecurityAgency/ghidra/releases/download/{GHIDRA_TAG}/{GHIDRA_ZIP}",
                zpath,
            )
            extract_tmp = Path(tmp) / "unpacked"
            with zipfile.ZipFile(zpath) as zf:
                zf.extractall(extract_tmp)
            inner = next(extract_tmp.iterdir())
            if ghidra_dir.exists():
                shutil.rmtree(ghidra_dir)
            shutil.move(str(inner), str(ghidra_dir))
            for exe in (
                ghidra_dir / "support" / "analyzeHeadless",
                ghidra_dir / "Ghidra" / "Features" / "Decompiler" / "os" / "linux_x86_64" / "decompile",
            ):
                if exe.is_file():
                    exe.chmod(exe.stat().st_mode | 0o111)
        print(f"[+] Installed Ghidra {GHIDRA_VERSION} to {ghidra_dir}")

    if not ghidra_decompiler_exists(ghidra_dir):
        print(
            f"[!] Note: Ghidra {GHIDRA_VERSION} does not ship a prebuilt native decompiler for {arch}.\n"
            f"    To build it locally on ARM64 / Raspberry Pi OS:\n"
            f"      sudo apt-get install -y build-essential bison flex zlib1g-dev\n"
            f"      cd {ghidra_dir}/Ghidra/Features/Decompiler/src/decompile/cpp && make -j$(nproc) decompile\n"
            f"      mkdir -p {ghidra_dir}/Ghidra/Features/Decompiler/os/linux_arm_64\n"
            f"      cp decompile {ghidra_dir}/Ghidra/Features/Decompiler/os/linux_arm_64/decompile"
        )


def extract_cpio_newc(data: bytes, out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    off = 0
    count = 0
    total = len(data)
    while off + 110 <= total:
        if data[off : off + 6] not in (b"070701", b"070702"):
            break
        mode = int(data[off + 14 : off + 22], 16)
        filesize = int(data[off + 54 : off + 62], 16)
        namesize = int(data[off + 94 : off + 102], 16)
        name_start = off + 110
        name_end = name_start + namesize
        name = data[name_start : name_end - 1].decode("utf-8", "replace")
        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        next_off = (data_end + 3) & ~3

        if name == "TRAILER!!!":
            break

        target = safe_join(out_dir, name)
        if target is not None and target != out_dir.resolve():
            ftype = stat.S_IFMT(mode)
            if ftype == stat.S_IFDIR:
                target.mkdir(parents=True, exist_ok=True)
            elif ftype == stat.S_IFLNK:
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                link_target = data[data_start:data_end].split(b"\x00", 1)[0].decode("utf-8", "replace")
                os.symlink(link_target, target)
            elif ftype == stat.S_IFREG:
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                target.write_bytes(data[data_start:data_end])
                try:
                    os.chmod(target, mode & 0o777)
                except OSError:
                    pass
            count += 1
        off = next_off
    return count


def extract_uimage_fallback(fw: Path, kernel_path: Path, header_txt: Path) -> bool:
    """Scan for Realtek or standard U-Boot uImage headers and decompress the kernel payload."""
    data = fw.read_bytes()
    total = len(data)
    found: tuple[int, tuple] | None = None

    def try_pos(pos: int) -> tuple | None:
        if pos + 64 > total:
            return None
        fields = struct.unpack(">IIIIIII BBBB 32s", data[pos : pos + 64])
        magic, _hcrc, _ts, ih_size, ih_load, ih_ep, _dcrc, _os, _arch, _typ, ih_comp, raw_name = fields
        if magic not in UIMAGE_MAGICS:
            return None
        if ih_size == 0 or ih_size > total - pos - 64:
            return None
        if ih_comp not in UIMAGE_COMP_MAP:
            return None
        name_bytes = raw_name.split(b"\x00", 1)[0]
        if not all(32 <= b <= 126 for b in name_bytes):
            return None
        return fields

    for pos in range(0, total - 64, 4096):
        hdr = try_pos(pos)
        if hdr is not None:
            found = (pos, hdr)
            break
    if found is None:
        for pos in range(total - 64):
            hdr = try_pos(pos)
            if hdr is not None:
                found = (pos, hdr)
                break
    if found is None:
        print("[-] No Realtek or U-Boot uImage header found in firmware image.")
        return False

    pos, fields = found
    magic, hcrc, ts, ih_size, ih_load, ih_ep, dcrc, ih_os, ih_arch, ih_type, ih_comp, raw_name = fields
    name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
    payload = data[pos + 64 : pos + 64 + ih_size]

    try:
        if ih_comp == 0:
            kernel_data = payload
        elif ih_comp == 1:
            kernel_data = zlib.decompress(payload, 16 + zlib.MAX_WBITS)
        elif ih_comp == 2:
            kernel_data = bz2.decompress(payload)
        elif ih_comp == 3:
            try:
                kernel_data = lzma.decompress(payload)
            except lzma.LZMAError:
                with tempfile.NamedTemporaryFile(suffix=".lzma", delete=False) as tf:
                    tf.write(payload)
                    tmp_lz = tf.name
                try:
                    res = subprocess.run(["lzcat", tmp_lz], capture_output=True, check=True)
                    kernel_data = res.stdout
                finally:
                    os.unlink(tmp_lz)
        else:
            print(f"[-] Unsupported uImage compression ({ih_comp}) at 0x{pos:x}.")
            return False
    except Exception as e:
        print(f"[-] Failed to decompress uImage payload at 0x{pos:x}: {e}")
        return False

    kernel_path.write_bytes(kernel_data)
    hdr_text = "\n".join([
        f"Magic:         0x{magic:08X}",
        f"Header Offset: 0x{pos:08X}",
        f"Header CRC:    0x{hcrc:08X}",
        f"Timestamp:     0x{ts:08X}",
        f"Data Size:     {ih_size} bytes (0x{ih_size:X})",
        f"Load Address:  0x{ih_load:08X}",
        f"Entry Point:   0x{ih_ep:08X}",
        f"Data CRC:      0x{dcrc:08X}",
        f"OS/Arch/Type:  {ih_os}/{ih_arch}/{ih_type}",
        f"Compression:   {UIMAGE_COMP_MAP.get(ih_comp, ih_comp)}",
        f"Name:          {name}",
    ]) + "\n"
    header_txt.write_text(hdr_text)
    print(f"[+] Extracted uImage kernel (magic=0x{magic:08X}, comp={UIMAGE_COMP_MAP.get(ih_comp)}, name={name!r}) at 0x{pos:x}")
    return True


def extract_initramfs_from_kernel(kernel_path: Path, rootfs_dir: Path) -> bool:
    if not kernel_path.is_file():
        return False
    kernel_data = kernel_path.read_bytes()

    # 1. Compressed embedded initramfs streams (gzip, xz, bzip2)
    streams = (
        ("gzip", b"\x1f\x8b\x08", lambda buf: zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(buf)),
        ("xz", b"\xfd7zXZ\x00", lambda buf: lzma.LZMADecompressor().decompress(buf)),
        ("bzip2", b"BZh", lambda buf: bz2.BZ2Decompressor().decompress(buf)),
    )
    for label, magic, decomp_fn in streams:
        start = 0
        while True:
            pos = kernel_data.find(magic, start)
            if pos == -1:
                break
            try:
                dec = decomp_fn(kernel_data[pos:])
                if dec[:6] in (b"070701", b"070702"):
                    n = extract_cpio_newc(dec, rootfs_dir)
                    if n > 0:
                        print(f"[+] Extracted {label}-compressed initramfs CPIO at kernel+0x{pos:x} ({n} entries)")
                        return True
            except Exception:
                pass
            start = pos + 1

    # 2. Uncompressed embedded CPIO newc archive
    for cpio_magic in (b"070701", b"070702"):
        start = 0
        while True:
            pos = kernel_data.find(cpio_magic, start)
            if pos == -1:
                break
            if pos + 110 <= len(kernel_data):
                try:
                    namesize = int(kernel_data[pos + 94 : pos + 102], 16)
                    if 1 <= namesize <= 256 and pos + 110 + namesize <= len(kernel_data):
                        name_raw = kernel_data[pos + 110 : pos + 110 + namesize]
                        if name_raw.endswith(b"\x00") and all(32 <= b < 127 for b in name_raw[:-1]):
                            n = extract_cpio_newc(kernel_data[pos:], rootfs_dir)
                            if n > 0:
                                print(f"[+] Extracted uncompressed initramfs CPIO at kernel+0x{pos:x} ({n} entries)")
                                return True
                except ValueError:
                    pass
            start = pos + 1

    print("[-] No embedded CPIO initramfs found in kernel.")
    return False


def has_jffs2_magic(path: Path) -> bool:
    data = path.read_bytes()
    return find_jffs2_offset(data) != -1


def find_jffs2_offset(data: bytes) -> int:
    if len(data) < 0x10000:
        return -1
    for off in range(0, len(data), 0x10000):
        if data[off : off + 2] in (b"\x19\x85", b"\x85\x19"):
            return off
    return -1


def has_squashfs_magic(path: Path) -> int:
    data = path.read_bytes()
    for m in (b"hsqs", b"sqsh"):
        pos = data.find(m)
        if pos != -1:
            return pos
    return -1


def safe_extract_tar(archive: Path, dest: Path) -> bool:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(archive, "r:*") as tf:
            members = []
            for m in tf.getmembers():
                if m.isdev():
                    continue
                if safe_join(dest, m.name) is None:
                    continue
                members.append(m)
            tf.extractall(path=dest, members=members, filter="fully_trusted")
        return True
    except Exception as e:
        print(f"[-] Failed to extract tar {archive}: {e}")
        return False


def inspect_elf(path: Path) -> dict | None:
    try:
        with path.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                return None
            f.seek(0)
            elf = ELFFile(f)
            sym_count = 0
            has_symtab = False
            for sec in elf.iter_sections():
                if isinstance(sec, SymbolTableSection):
                    if sec.name == ".symtab":
                        has_symtab = True
                    sym_count += sec.num_symbols()
            return {
                "size": path.stat().st_size,
                "type": elf.header["e_type"],
                "machine": elf.header["e_machine"],
                "endian": "LE" if elf.little_endian else "BE",
                "bits": elf.elfclass,
                "stripped": "no" if has_symtab else "yes",
                "symbols": sym_count,
            }
    except Exception:
        return None


def is_boot_script(out: Path, p: Path) -> bool:
    rel = str(p.relative_to(out))
    if p.stat().st_size >= 100000:
        return False
    if (
        any(rel.endswith(s) for s in ("/etc/inittab", "/etc/preinit", "/etc/profile", "/rc.local", "/rcS", "/linuxrc", ".sh", "/do", "/do_next"))
        or re.search(r"/etc/rc[^/]*$", rel)
        or "etc/init.d/" in rel
        or "etc/rc.d/" in rel
    ):
        return True
    parts = Path(rel).parts
    if ("etc" in parts or len(parts) <= 3) and p.stat().st_size > 2:
        try:
            with p.open("rb") as f:
                if f.read(2) == b"#!":
                    return True
        except OSError:
            pass
    return False


def unpack_firmware(fw: Path, ws: Path, tools_root: Path) -> list[Path]:
    out = ws / "extracted"
    out.mkdir(parents=True, exist_ok=True)
    tools_dst = ws / "tools"
    tools_dst.mkdir(parents=True, exist_ok=True)
    for script_name in ("extract_kernel.py", "kernel_partitions.py", "parse_hwp.py"):
        src = tools_root / script_name
        if src.is_file():
            shutil.copy2(src, tools_dst / script_name)

    kernel_path = out / "vmlinux.bin"
    header_txt = out / "kernel_header.txt"
    ek_script = tools_root / "extract_kernel.py"
    if ek_script.is_file():
        hdr_res = subprocess.run(
            ["uv", "run", str(ek_script), str(fw), str(kernel_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if hdr_res.stdout.strip():
            header_txt.write_text(hdr_res.stdout)
            print(hdr_res.stdout.strip())
        elif hdr_res.returncode != 0 and hdr_res.stderr.strip():
            print(f"[!] extract_kernel.py returned {hdr_res.returncode}: {hdr_res.stderr.strip()}")

    if not kernel_path.is_file() or kernel_path.stat().st_size == 0:
        extract_uimage_fallback(fw, kernel_path, header_txt)

    rootfs_dir = out / "rootfs"
    if kernel_path.is_file() and kernel_path.stat().st_size > 0:
        extract_initramfs_from_kernel(kernel_path, rootfs_dir)
    else:
        print("[!] No kernel extracted; continuing with raw filesystem scan.")

    parts_dir = out / "partitions"
    parts_dir.mkdir(parents=True, exist_ok=True)
    kp_script = tools_root / "kernel_partitions.py"
    if kernel_path.is_file() and kernel_path.stat().st_size > 0 and kp_script.is_file():
        pt_res = subprocess.run(
            ["uv", "run", str(kp_script), "--split", str(kernel_path), str(fw)],
            cwd=str(parts_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if pt_res.stdout.strip():
            (parts_dir / "partition_table.txt").write_text(pt_res.stdout)
            print(pt_res.stdout.strip())
        elif pt_res.returncode != 0:
            print(f"[!] kernel_partitions.py returned {pt_res.returncode} (non-Realtek layout?); falling back to raw scan.")

    jffs2_dir = out / "jffs2"
    jffs2_extracted: List[str] = []
    part_bins = sorted(parts_dir.glob("*.bin"))
    if part_bins:
        for pfile in part_bins:
            if has_jffs2_magic(pfile):
                dest = jffs2_dir / pfile.stem
                dest.mkdir(parents=True, exist_ok=True)
                print(f"[*] Extracting JFFS2 {pfile.name} -> {dest.relative_to(ws)}")
                res = subprocess.run(
                    ["uvx", "--from", "jefferson", "jefferson", "-f", "-d", str(dest), str(pfile)],
                    capture_output=True,
                    text=True,
                )
                if res.returncode == 0:
                    n_files = sum(1 for _ in dest.rglob("*") if _.is_file())
                    jffs2_extracted.append(f"{pfile.name} ({n_files} files)")
                    print(f"[+] Extracted {pfile.name}: {n_files} files")
                else:
                    print(f"[-] jefferson failed on {pfile.name}: {res.stderr.strip()}")
            sq_off = has_squashfs_magic(pfile)
            if sq_off != -1 and shutil.which("unsquashfs"):
                dest = out / "squashfs" / pfile.stem
                subprocess.run(["unsquashfs", "-o", str(sq_off), "-d", str(dest), str(pfile)], check=False)
    else:
        print("[!] No MTD partitions split; scanning raw firmware image for SquashFS/JFFS2.")
        sq_off = has_squashfs_magic(fw)
        if sq_off != -1 and shutil.which("unsquashfs"):
            dest = out / "squashfs" / "raw_squashfs"
            print(f"[*] Extracting SquashFS at raw offset 0x{sq_off:x} -> {dest.relative_to(ws)}")
            subprocess.run(["unsquashfs", "-o", str(sq_off), "-d", str(dest), str(fw)], check=False)
        raw_bytes = fw.read_bytes()
        j_off = find_jffs2_offset(raw_bytes)
        if j_off != -1:
            dest = jffs2_dir / "raw_jffs2"
            dest.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(suffix=".jffs2", delete=False) as tf:
                tf.write(raw_bytes[j_off:])
                tmp_j = Path(tf.name)
            try:
                print(f"[*] Extracting JFFS2 at raw offset 0x{j_off:x} -> {dest.relative_to(ws)}")
                res = subprocess.run(
                    ["uvx", "--from", "jefferson", "jefferson", "-f", "-d", str(dest), str(tmp_j)],
                    capture_output=True,
                    text=True,
                )
                if res.returncode == 0:
                    n_files = sum(1 for _ in dest.rglob("*") if _.is_file())
                    jffs2_extracted.append(f"raw@0x{j_off:x} ({n_files} files)")
                    print(f"[+] Extracted raw JFFS2: {n_files} files")
                else:
                    print(f"[-] jefferson failed on raw JFFS2: {res.stderr.strip()}")
            finally:
                tmp_j.unlink(missing_ok=True)

    apps_dir = out / "apps"
    archives_found: List[Tuple[Path, Path]] = []
    for root in (rootfs_dir, jffs2_dir, out / "squashfs"):
        if not root.exists():
            continue
        for pat in ("*.tar.gz", "*.tgz", "*.tar.xz", "*.tar.bz2", "*.tar"):
            for arc in sorted(root.rglob(pat)):
                if not arc.is_file() or arc.is_symlink():
                    continue
                stem = arc.name
                for suf in (".tar.gz", ".tar.xz", ".tar.bz2", ".tgz", ".tar"):
                    if stem.endswith(suf):
                        stem = stem[: -len(suf)]
                        break
                dest = apps_dir / stem
                idx = 2
                while dest.exists():
                    dest = apps_dir / f"{stem}_{idx}"
                    idx += 1
                if safe_extract_tar(arc, dest):
                    n_files = sum(1 for _ in dest.rglob("*") if _.is_file())
                    print(f"[+] Unpacked {arc.relative_to(out)} -> {dest.relative_to(out)} ({n_files} files)")
                    archives_found.append((arc, dest))

    hwp_info = "Not found"
    parse_hwp_script = tools_root / "parse_hwp.py"
    hwp_candidates = list(out.rglob("rtcore.ko"))
    if not hwp_candidates:
        for ko in sorted(out.rglob("*.ko")):
            if not ko.is_file() or ko.is_symlink():
                continue
            try:
                if b"hwp_hwProfile_list" in ko.read_bytes():
                    hwp_candidates.append(ko)
                    break
            except OSError:
                continue
    if hwp_candidates and parse_hwp_script.is_file():
        rtcore = hwp_candidates[0]
        hwp_res = subprocess.run(
            ["uv", "run", str(parse_hwp_script), str(rtcore)],
            capture_output=True,
            text=True,
            check=False,
        )
        if hwp_res.returncode == 0 and hwp_res.stdout.strip():
            (out / "hwp_profiles.c").write_text(hwp_res.stdout)
            hwp_info = f"Parsed from `{rtcore.relative_to(out)}` -> `hwp_profiles.c` ({len(hwp_res.stdout)} bytes)"
        else:
            hwp_info = f"Skipped/failed on `{rtcore.relative_to(out)}`: {hwp_res.stderr.strip()}"

    elfs = []
    boot_scripts = []
    for p in sorted(out.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = str(p.relative_to(out))
        if is_boot_script(out, p):
            boot_scripts.append(f"- `{rel}` ({p.stat().st_size} bytes)")
        if p.parent == parts_dir or p == kernel_path:
            continue
        info = inspect_elf(p)
        if info:
            elfs.append((p.relative_to(out), info))

    elfs.sort(key=lambda x: (-x[1]["size"], str(x[0])))

    kh_text = header_txt.read_text().strip() if header_txt.is_file() else "(not found)"
    pt_txt_path = parts_dir / "partition_table.txt"
    pt_text = pt_txt_path.read_text().strip() if pt_txt_path.is_file() else "(not detected)"
    sq_extracted = sorted(d.name for d in (out / "squashfs").iterdir() if d.is_dir()) if (out / "squashfs").is_dir() else []

    lines = [
        f"# Firmware Inventory: `{fw.name}`",
        "",
        f"- **Firmware size**: {fw.stat().st_size:,} bytes (0x{fw.stat().st_size:x})",
        f"- **HWP Profiles**: {hwp_info}",
        "",
        "## Kernel Header",
        "```text",
        kh_text,
        "```",
        "",
        "## MTD Partition Table",
        "```text",
        pt_text,
        "```",
        "",
        "## Extracted JFFS2 Partitions",
    ]
    lines.extend([f"- `{item}`" for item in jffs2_extracted] or ["- None"])
    if sq_extracted:
        lines.extend(["", "## Extracted SquashFS Partitions"])
        lines.extend([f"- `{item}/`" for item in sq_extracted])
    lines.extend(["", "## Unpacked Nested Archives"])
    lines.extend([f"- `{a.relative_to(out)}` -> `{d.relative_to(out)}/`" for a, d in archives_found] or ["- None"])
    lines.extend(["", "## Notable Boot / Init Scripts"])
    lines.extend(boot_scripts or ["- None"])
    lines.extend([
        "",
        f"## ELF Binaries & Kernel Modules ({len(elfs)} total)",
        "",
        "| Path | Size | Type | Arch | Endian | Stripped | Symbols |",
        "| :--- | ---: | :--- | :--- | :--- | :--- | ---: |",
    ])
    for rel, info in elfs:
        lines.append(
            f"| `{rel}` | {info['size']:,} | {info['type']} | {info['machine']} {info['bits']}b | {info['endian']} | {info['stripped']} | {info['symbols']} |"
        )
    (out / "inventory.md").write_text("\n".join(lines) + "\n")
    print(f"[+] Wrote extracted/inventory.md ({len(elfs)} ELFs)")
    return [out / rel for rel, _ in elfs]


def extract_env_kv(bin_path: Path) -> list[str]:
    """Extract printable key=value U-Boot environment strings from a flash partition."""
    if not bin_path.is_file():
        return []
    data = bin_path.read_bytes()
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{3,}", data):
        s = m.group(0).decode("ascii", "replace").strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_.-]*=", s):
            out.append(s)
    return out


def find_hwp_match(hwp_path: Path, boardmodel: str) -> tuple[str, int, int, list[str]] | None:
    if not hwp_path.is_file() or not boardmodel:
        return None
    lines = hwp_path.read_text(errors="replace").splitlines()
    # Find matching .identifier.name = "<boardmodel>"
    hit_idx = None
    for i, ln in enumerate(lines):
        if f'"{boardmodel}"' in ln and "identifier.name" in ln:
            hit_idx = i
            break
    if hit_idx is None:
        return None
    # Walk back to find preceding hwp_swDescp_t block start
    start = max(0, hit_idx - 120)
    for j in range(hit_idx, max(-1, hit_idx - 160), -1):
        if lines[j].startswith("static hwp_swDescp_t "):
            start = j
            break
    end = min(len(lines), hit_idx + 20)
    for j in range(hit_idx, min(len(lines), hit_idx + 40)):
        if lines[j].strip() == "};":
            end = j + 1
            break
    summary = []
    for ln in lines[start:end]:
        s = ln.strip()
        if any(k in s for k in (".chip_id", ".mac_id =", ".led_active", ".led_if_sel", ".phy.descp", ".chip = RTK_PHYTYPE")):
            summary.append(s)
    return (boardmodel, start + 1, end, summary)


def detect_target_arch(ws: Path) -> str:
    """Detect target CPU architecture, bit-width, and endianness from extracted ELFs."""
    out = ws / "extracted"
    parts_dir = out / "partitions"
    best: tuple[int, dict] | None = None
    for p in sorted(out.rglob("*")):
        if not p.is_file() or p.is_symlink() or p.parent == parts_dir or p.name == "vmlinux.bin":
            continue
        info = inspect_elf(p)
        if not info:
            continue
        priority = 2 if p.suffix == ".ko" else (1 if info["type"] == "ET_EXEC" else 0)
        score = priority * 1_000_000_000 + info["size"]
        if best is None or score > best[0]:
            best = (score, info)
    if best is None:
        return "Unknown"
    info = best[1]
    mach_map = {
        "EM_MIPS": "MIPS",
        "EM_ARM": "ARM",
        "EM_AARCH64": "AArch64",
        "EM_X86_64": "x86_64",
        "EM_386": "x86",
        "EM_RISCV": "RISC-V",
        "EM_PPC": "PowerPC",
    }
    mach = mach_map.get(info["machine"], info["machine"])
    endian = "Little-Endian" if info["endian"] == "LE" else "Big-Endian"
    return f"{mach} {info['bits']}-bit {endian}"


def _chip_id_to_family(cid_str: str) -> str | None:
    s = cid_str.lower().replace("0x", "")
    if s.startswith(("838", "833")):
        return "maple"
    if s.startswith(("839", "835")):
        return "cypress"
    if s.startswith("930"):
        return "longan"
    if s.startswith("931"):
        return "mango"
    return None


def _text_to_family(text: str) -> str | None:
    low = text.lower()
    if re.search(r"\b(rtl931\d|mango)\b", low):
        return "mango"
    if re.search(r"\b(rtl930\d|longan)\b", low):
        return "longan"
    if re.search(r"\b(rtl839\d|rtl835\d|cypress)\b", low):
        return "cypress"
    if re.search(r"\b(rtl838\d|rtl833\d|maple)\b", low):
        return "maple"
    return None


def detect_chip_family(ws: Path, override: str = "auto") -> str:
    """Detect Realtek switch chip family (maple/cypress/longan/mango) from firmware artifacts."""
    out = ws / "extracted"
    out.mkdir(parents=True, exist_ok=True)
    if override and override != "auto":
        family = override.lower()
        (out / "chip_family.txt").write_text(family + "\n")
        return family

    family = "unknown"
    boardmodel = ""
    parts_dir = out / "partitions"
    if parts_dir.is_dir():
        for p in sorted(parts_dir.glob("*.bin")):
            if p.stat().st_size <= 1024 * 1024:
                for kv in extract_env_kv(p):
                    if kv.startswith("boardmodel="):
                        boardmodel = kv.split("=", 1)[1].strip()
                        break
            if boardmodel:
                break

    # Signal 1: HWP profile chip_id (prefer matched boardmodel, else dominant chip_id)
    hwp_path = out / "hwp_profiles.c"
    if hwp_path.is_file():
        if boardmodel:
            hm = find_hwp_match(hwp_path, boardmodel)
            if hm:
                for ln in hm[3]:
                    m = re.search(r"\.chip_id\s*=\s*.*?(?:RTL)?(83[3589]\d|93[01]\d|0x[0-9a-fA-F]+)", ln, re.I)
                    if m:
                        fam = _chip_id_to_family(m.group(1))
                        if fam:
                            family = fam
                            break
        if family == "unknown":
            counts: Counter[str] = Counter()
            for m in re.finditer(r"\.chip_id\s*=\s*.*?(?:RTL|0x)(83[3589][0-9a-fA-F]*|93[01][0-9a-fA-F]*)", hwp_path.read_text(errors="replace"), re.I):
                fam = _chip_id_to_family(m.group(1))
                if fam:
                    counts[fam] += 1
            if counts:
                family = counts.most_common(1)[0][0]

    # Signal 2: kernel_header.txt uImage magic
    if family == "unknown":
        kh = out / "kernel_header.txt"
        if kh.is_file():
            m = re.search(r"Magic:\s*(0x[0-9A-Fa-f]+)", kh.read_text(errors="replace"))
            if m:
                magic_val = int(m.group(1), 16)
                if magic_val in UIMAGE_MAGIC_FAMILY:
                    family = UIMAGE_MAGIC_FAMILY[magic_val]

    # Signal 3: boardmodel, env strings, board metadata text files, filenames, and kernel/module strings
    if family == "unknown":
        chunks: list[str] = []
        if boardmodel:
            chunks.append(boardmodel)
        if parts_dir.is_dir():
            for p in sorted(parts_dir.glob("*.bin")):
                if p.stat().st_size <= 1024 * 1024:
                    chunks.extend(extract_env_kv(p)[:40])
        for p in sorted(out.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            name_low = p.name.lower()
            chunks.append(name_low)
            if (
                any(k in name_low for k in ("board", "swinfo", "version", "os-release", "issue", "banner", "hwinfo", "model"))
                and p.stat().st_size <= 64 * 1024
            ):
                try:
                    raw = p.read_bytes()
                    if b"\x00" not in raw[:512]:
                        chunks.append(raw.decode("utf-8", "replace"))
                except OSError:
                    pass
        fam = _text_to_family("\n".join(chunks))
        if fam:
            family = fam

    if family == "unknown":
        # Light scan of vmlinux.bin / *.ko for explicit chip strings
        counts = Counter()
        cands = ([out / "vmlinux.bin"] if (out / "vmlinux.bin").is_file() else []) + sorted(out.rglob("*.ko"))[:12]
        for c in cands:
            try:
                data = c.read_bytes()
            except OSError:
                continue
            for fam, rx in (
                ("mango", rb"rtl931[0-3]"),
                ("longan", rb"rtl930[0-3]"),
                ("cypress", rb"rtl839[0-6]|rtl835[1-3]"),
                ("maple", rb"rtl838[0-2]|rtl833[02]"),
            ):
                n = len(re.findall(rx, data, re.I))
                if n:
                    counts[fam] += n
        if counts:
            family = counts.most_common(1)[0][0]

    (out / "chip_family.txt").write_text(family + "\n")
    print(f"[+] Detected chip family: {family}")
    return family


def is_env_partition(p: Path) -> bool:
    name_up = p.stem.upper()
    if any(skip in name_up for skip in ("LOADER", "RUNTIME", "KERNEL", "ROOTFS")):
        return False
    if p.stat().st_size <= 1024 * 1024:
        return True
    return any(k in name_up for k in ("BDINFO", "SYSINFO", "ENV", "UBOOT", "OEM", "CFG", "CONFIG", "NVRAM", "BOARD"))


def is_metadata_file(p: Path) -> bool:
    low = p.name.lower()
    rel_low = str(p).lower()
    if p.suffix.lower() in (".bin", ".ko", ".so", ".o", ".gz", ".xz", ".bz2", ".tar", ".tgz", ".png", ".jpg", ".gif", ".ico", ".js", ".css", ".html"):
        return False
    if p.stat().st_size == 0 or p.stat().st_size > 64 * 1024:
        return False
    return (
        low in ("swinfo.txt", "board.json", "os-release", "issue", "banner", "switch.cfg")
        or low.startswith("version")
        or ("board" in low and "info" in low)
        or ("hw" in low and "info" in low)
        or "model" in low
        or (low.endswith(".cfg") and "etc/" in rel_low)
        or low == "switch.cfg"
    )


def generate_board_info(ws: Path, chip_family: str, target_arch: str) -> str:
    """Create extracted/board_info.md with separately attributed partition env vars, metadata & HWP match."""
    out = ws / "extracted"
    parts_dir = out / "partitions"
    sections = [
        "# Board Identity & Configuration",
        "",
        f"- **Target Architecture**: {target_arch}",
        f"- **Detected SoC Family**: `{chip_family}`",
        "",
    ]
    boardmodel = ""
    env_bullets: list[str] = []

    if parts_dir.is_dir():
        for p in sorted(parts_dir.glob("*.bin")):
            if not is_env_partition(p):
                continue
            kvs = extract_env_kv(p)
            # Always include BDINFO/SYSINFO/ENV/BOARD even if empty; skip completely empty generic partitions
            name_up = p.stem.upper()
            always_show = any(k in name_up for k in ("BDINFO", "SYSINFO", "ENV", "BOARD", "UBOOT"))
            if not kvs and not always_show:
                continue
            sections.append(f"## Partition `extracted/partitions/{p.name}`")
            if kvs:
                sections.append("```text")
                sections.extend(kvs[:40])
                sections.append("```")
                for kv in kvs:
                    if kv.startswith("boardmodel=") and not boardmodel:
                        boardmodel = kv.split("=", 1)[1].strip()
                picked = [k for k in kvs if any(k.startswith(pref) for pref in ("boardmodel=", "ledModeInitSkip=", "bootargs=", "ethaddr=", "model="))]
                env_bullets.append(f"- `{p.name}`: " + (", ".join(f"`{x}`" for x in picked[:4]) if picked else f"{len(kvs)} env vars"))
            else:
                sections.append("*(No printable `key=value` U-Boot environment strings found.)*")
                env_bullets.append(f"- `{p.name}`: *(empty / no env strings)*")
            sections.append("")

    meta_bullets: list[str] = []
    meta_files = [
        p for p in sorted(out.rglob("*"))
        if p.is_file() and not p.is_symlink() and p.parent != parts_dir and is_metadata_file(p)
    ]
    for mf in meta_files[:10]:
        try:
            raw = mf.read_bytes()
            if b"\x00" in raw[:512]:
                continue
            text = raw.decode("utf-8", "replace").strip()
        except OSError:
            continue
        if not text:
            continue
        rel = mf.relative_to(ws)
        if mf.name.lower().endswith(".cfg"):
            interesting = [
                f"{idx}: {ln}"
                for idx, ln in enumerate(text.splitlines(), 1)
                if re.search(r"^(interface\s+|\s*poe\b|\s*led\b|\s*switchport\s+mode)", ln, re.I)
            ]
            if interesting:
                sections.append(f"## `{rel}` (port/PoE/LED excerpt)")
                sections.append("```text")
                sections.extend(interesting[:60])
                sections.append("```")
                sections.append("")
        else:
            lines = text.splitlines()
            sections.append(f"## `{rel}`")
            sections.append("```text")
            sections.extend(lines[:40])
            if len(lines) > 40:
                sections.append(f"... ({len(lines) - 40} more lines truncated)")
            sections.append("```")
            sections.append("")
            if mf.name.lower() == "swinfo.txt":
                sw_kvs = [ln.strip() for ln in lines if ":" in ln]
                kept = [k for k in sw_kvs if any(k.startswith(pref) for pref in ("device_type:", "port_type:", "led_type:", "poe_", "baud_rate:"))]
                if kept:
                    meta_bullets.append(f"- `{rel}`: " + ", ".join(f"`{x}`" for x in kept))
            elif len(meta_bullets) < 3:
                preview = next((ln.strip() for ln in lines if ln.strip()), "")
                if preview:
                    meta_bullets.append(f"- `{rel}`: `{preview[:90]}`")

    hwp_path = out / "hwp_profiles.c"
    hwp_line = "Not matched automatically"
    if hwp_path.is_file():
        hwp_text = hwp_path.read_text(errors="replace")
        if boardmodel:
            hm = find_hwp_match(hwp_path, boardmodel)
            if hm:
                bm, sline, eline, hsum = hm
                hwp_line = f"`{bm}` (`extracted/hwp_profiles.c:{sline}-{eline}`)"
                sections.append(f"## Matched Hardware Profile: {hwp_line}")
                sections.append("```c")
                sections.extend(hsum[:40])
                sections.append("```")
                sections.append("")
        if hwp_line == "Not matched automatically":
            n_profs = len(re.findall(r"^static hwp_hwProfile_t ", hwp_text, re.M))
            cids = sorted(set(re.findall(r"\.chip_id\s*=\s*([A-Za-z0-9_]+)", hwp_text)))
            hwp_line = f"{n_profs} profile(s) parsed (chip_ids: {', '.join(cids[:6]) or 'unknown'})"
            sections.append(f"## Hardware Profiles (`extracted/hwp_profiles.c`)")
            sections.append(f"- {hwp_line}")
            sections.append("")

    (out / "board_info.md").write_text("\n".join(sections) + "\n")
    print("[+] Wrote extracted/board_info.md")

    bullets = [f"- Target: **{target_arch}**, SoC family: `{chip_family}`"]
    bullets.extend(env_bullets[:6])
    bullets.extend(meta_bullets[:4])
    if hwp_path.is_file():
        bullets.append(f"- HWP profiles: {hwp_line}")
    bullets.append("- Full details: `extracted/board_info.md`")
    return "\n".join(bullets)


def _is_shared_lib(name: str) -> bool:
    return (
        name.endswith(".so")
        or ".so." in name
        or name.startswith("ld-")
    )


def _is_excluded_utility(name: str) -> bool:
    low = name.lower()
    if low in GENERIC_BIN_EXCLUDE:
        return True
    return any(low.startswith(pref) for pref in GENERIC_BIN_EXCLUDE_PREFIXES)


def select_key_binaries(
    ws: Path,
    modules_only: bool,
    max_mb: float,
    explicit: list[str] | None,
    include_rtk: bool = False,
    max_apps: int = 12,
) -> list[Path]:
    out = ws / "extracted"
    parts_dir = out / "partitions"
    if explicit:
        picked = []
        for name in explicit:
            p = Path(name)
            if p.is_file():
                picked.append(p)
            else:
                matches = [c for c in out.rglob(name) if c.is_file()]
                if matches:
                    picked.append(matches[0])
        return picked

    picked: list[Path] = []
    seen: set[str] = set()
    max_bytes = int(max_mb * 1024 * 1024)

    # 1. All unique kernel modules (*.ko) under extracted/
    for p in sorted(out.rglob("*.ko")):
        if not p.is_file() or p.is_symlink():
            continue
        if p.name == "rtk.ko" and not include_rtk:
            continue
        if p.name not in seen and p.stat().st_size <= max_bytes:
            picked.append(p)
            seen.add(p.name)

    # 2. Score and select custom userspace executables generically
    if not modules_only and max_apps > 0:
        scored: list[tuple[int, int, int, int, Path]] = []
        for p in sorted(out.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            if p.parent == parts_dir or p.name == "vmlinux.bin" or p.suffix == ".ko":
                continue
            if _is_shared_lib(p.name) or _is_excluded_utility(p.name):
                continue
            sz = p.stat().st_size
            if sz > max_bytes or sz < 16 * 1024:
                continue
            info = inspect_elf(p)
            if not info or info["type"] not in ("ET_EXEC", "ET_DYN"):
                continue
            if p.name in seen:
                continue
            try:
                blob = p.read_bytes()
            except OSError:
                continue
            marker_hits = sum(1 for m in SWITCH_MARKERS if m in blob)
            unstripped_bonus = 1 if info["stripped"] == "no" else 0
            size_bonus = 1 if sz >= 128 * 1024 else 0
            scored.append((marker_hits, unstripped_bonus, size_bonus, sz, p))

        scored.sort(key=lambda x: (-x[0], -x[1], -x[2], -x[3], str(x[4])))
        for _m, _u, _sb, _sz, p in scored:
            if p.name in seen:
                continue
            picked.append(p)
            seen.add(p.name)
            if len([x for x in picked if x.suffix != ".ko"]) >= max_apps:
                break
    return picked


def write_python_strings(src: Path, dst: Path, min_len: int = 4) -> None:
    data = src.read_bytes()
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    with dst.open("w") as f:
        for m in pat.finditer(data):
            f.write(f"{m.start():7x} {m.group(0).decode('ascii', 'replace')}\n")


def write_python_symbols(src: Path, dst: Path) -> None:
    lines = []
    with src.open("rb") as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            for sym in sec.iter_symbols():
                if not sym.name:
                    continue
                lines.append(
                    f"{sym['st_value']:08x} {sym['st_size']:6d} {sym['st_info']['type']:12s} {sym['st_shndx']} {sym.name}"
                )
    dst.write_text("\n".join(lines) + "\n")


def build_text_indexes(ws: Path, targets: list[Path]) -> None:
    idx_root = ws / "indexes"
    idx_root.mkdir(parents=True, exist_ok=True)
    readelf = shutil.which("readelf") or shutil.which("mips-linux-gnu-readelf")
    strings_bin = shutil.which("strings")
    objdump = shutil.which("mips-linux-gnu-objdump") or shutil.which("objdump")

    for elf in targets:
        d = idx_root / elf.name
        d.mkdir(parents=True, exist_ok=True)
        if readelf:
            res = subprocess.run([readelf, "-sW", str(elf)], capture_output=True, text=True, errors="replace")
            (d / "symbols.txt").write_text(res.stdout)
        else:
            write_python_symbols(elf, d / "symbols.txt")
        if strings_bin:
            res = subprocess.run([strings_bin, "-t", "x", str(elf)], capture_output=True, text=True, errors="replace")
            (d / "strings.txt").write_text(res.stdout)
        else:
            write_python_strings(elf, d / "strings.txt")
        if objdump:
            res = subprocess.run([objdump, "-h", str(elf)], capture_output=True, text=True, errors="replace")
            (d / "sections.txt").write_text(res.stdout)

    # Also index raw vmlinux.bin and bootloader/env partitions
    raw_blobs: list[Path] = []
    if (ws / "extracted" / "vmlinux.bin").is_file():
        raw_blobs.append(ws / "extracted" / "vmlinux.bin")
    parts_dir = ws / "extracted" / "partitions"
    if parts_dir.is_dir():
        for p in sorted(parts_dir.glob("*.bin")):
            if p.stat().st_size <= 2 * 1024 * 1024 and any(
                k in p.stem.upper() for k in ("LOADER", "UBOOT", "BOOT", "BDINFO", "SYSINFO", "ENV", "OEM")
            ):
                raw_blobs.append(p)

    for raw in raw_blobs:
        d = idx_root / raw.name
        d.mkdir(parents=True, exist_ok=True)
        if strings_bin:
            res = subprocess.run([strings_bin, "-t", "x", str(raw)], capture_output=True, text=True, errors="replace")
            (d / "strings.txt").write_text(res.stdout)
        else:
            write_python_strings(raw, d / "strings.txt")

    print(f"[+] Built text indexes for {len(targets)} ELFs + {len(raw_blobs)} raw blobs -> indexes/")


def run_ghidra_full(ws: Path, targets: list[Path], cache: Path, keep_project: bool) -> bool:
    java_home = find_java_25(cache)
    ghidra_dir = find_ghidra(cache)
    if not java_home or not ghidra_dir:
        print("[!] Ghidra or JDK 25+ not found. Re-run with --install-tools or use --mode fast.")
        return False
    if not ghidra_decompiler_exists(ghidra_dir):
        print(f"[!] Ghidra native decompiler missing for {host_arch()}. See SKILL.md for ARM64 build steps or use --mode fast.")
        return False

    ram_mb = total_ram_mb()
    # Leave room for OS and native decompiler processes on low-RAM hosts
    heap_mb = max(1024, min(4096, int(ram_mb * 0.45)))
    cpus = max(1, min(4, os.cpu_count() or 2))

    env = os.environ.copy()
    env["JAVA_HOME"] = str(java_home)
    env["GHIDRA_INSTALL_DIR"] = str(ghidra_dir)
    env["MAXMEM"] = f"{heap_mb}M"

    proj_dir = ws / "ghidra_proj"
    if proj_dir.exists():
        shutil.rmtree(proj_dir)
    proj_dir.mkdir(parents=True, exist_ok=True)

    log_fp = ws / "ghidra_analyze.log"
    print(f"[*] Running Ghidra headless analysis on {len(targets)} binaries (MAXMEM={heap_mb}M, cpus={cpus})...")
    cmd = [
        str(ghidra_dir / "support" / "analyzeHeadless"),
        str(proj_dir),
        "fw",
        "-import",
        *[str(p) for p in targets],
        "-analysisTimeoutPerFile",
        "180",
        "-max-cpu",
        str(cpus),
    ]
    with log_fp.open("w") as logf, open(os.devnull, "rb") as devnull:
        res = subprocess.run(cmd, stdin=devnull, stdout=logf, stderr=subprocess.STDOUT, env=env)
    if res.returncode != 0:
        print(f"[-] Ghidra analyzeHeadless failed (see {log_fp}).")
        return False

    dec_dir = ws / "decompiled"
    if dec_dir.exists():
        shutil.rmtree(dec_dir)
    exporter = Path(__file__).resolve().parent / "ghidra_export.py"
    print(f"[*] Exporting decompiled C + TSV indexes -> decompiled/ ...")
    res = subprocess.run(
        ["uv", "run", str(exporter), "--project-dir", str(proj_dir), "--project-name", "fw", "--out-dir", str(dec_dir)],
        env=env,
    )
    if res.returncode != 0:
        print("[-] ghidra_export.py failed.")
        return False

    if not keep_project:
        shutil.rmtree(proj_dir, ignore_errors=True)
        print("[+] Removed temporary ghidra_proj/ to save disk space (pass --keep-project to retain).")
    return True


def _ref_sdk_index_current(idx_db: Path) -> bool:
    if not idx_db.is_file():
        return False
    try:
        conn = sqlite3.connect(str(idx_db))
        row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        conn.close()
        return row is not None and row[0] == REF_SDK_SCHEMA_VERSION
    except sqlite3.Error:
        return False


def setup_ref_sdk(ws: Path, cache: Path, repo_url: str) -> bool:
    """Sparse-clone and SQLite-index reference Realtek SDK once in cache, then symlink into ws."""
    ref_dir = cache / "ref-sdk"
    clone_dir = ref_dir / "dms-1250-rtk-sdk"
    sdk_root = clone_dir / REF_SDK_SPARSE_PATH
    idx_db = ref_dir / "ref_sdk_index.sqlite"

    if not sdk_root.is_dir():
        if not shutil.which("git"):
            print("[!] git not found; skipping reference SDK setup (pass --no-ref-sdk to silence).")
            return False
        ref_dir.mkdir(parents=True, exist_ok=True)
        print(f"[*] Sparse-cloning reference Realtek SDK from {repo_url} ...")
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", repo_url, str(clone_dir)],
                check=True,
                stdin=subprocess.DEVNULL,
            )
            subprocess.run(
                ["git", "-C", str(clone_dir), "sparse-checkout", "set", REF_SDK_SPARSE_PATH],
                check=True,
                stdin=subprocess.DEVNULL,
            )
        except Exception as e:
            print(f"[!] Reference SDK clone failed (offline or unreachable?): {e}. Continuing without ref_sdk.")
            if clone_dir.exists() and not sdk_root.is_dir():
                shutil.rmtree(clone_dir, ignore_errors=True)
            return False
    else:
        print(f"[+] Reusing cached reference SDK at {sdk_root}")

    if not sdk_root.is_dir():
        print(f"[!] Sparse path {REF_SDK_SPARSE_PATH} missing in {clone_dir}; skipping ref_sdk.")
        return False

    if not _ref_sdk_index_current(idx_db):
        indexer = Path(__file__).resolve().parent / "sdk_index.py"
        reason = "rebuilding legacy/stale index" if idx_db.is_file() else "building index"
        print(f"[*] Reference SDK SQLite index ({reason}, schema v{REF_SDK_SCHEMA_VERSION}) -> {idx_db} ...")
        res = subprocess.run([sys.executable, str(indexer), str(sdk_root), str(idx_db)], check=False)
        if res.returncode != 0 or not _ref_sdk_index_current(idx_db):
            print("[!] sdk_index.py failed; continuing without ref_sdk index.")
            return False
    else:
        print(f"[+] Reusing cached reference SDK index at {idx_db} (schema v{REF_SDK_SCHEMA_VERSION})")

    ws_sdk = ws / "ref_sdk"
    if ws_sdk.is_symlink() or ws_sdk.exists():
        if ws_sdk.is_symlink() or ws_sdk.is_file():
            ws_sdk.unlink()
        else:
            shutil.rmtree(ws_sdk)
    ws_sdk.symlink_to(sdk_root)

    ws_db = ws / "ref_sdk_index.sqlite"
    if ws_db.is_symlink() or ws_db.exists():
        ws_db.unlink()
    ws_db.symlink_to(idx_db)

    scripts_dir = ws / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(Path(__file__).resolve().parent / "sdk_query.py", scripts_dir / "sdk_query.py")
    (scripts_dir / "sdk_query.py").chmod(0o755)
    print("[+] Linked ref_sdk/, ref_sdk_index.sqlite, and copied scripts/sdk_query.py")
    return True


def render_agents_md(
    ws: Path,
    fw_name: str,
    fw_size: int,
    mode: str,
    targets: list[Path],
    board_summary: str,
    chip_family: str = "unknown",
    target_arch: str = "Unknown",
    has_ref_sdk: bool = False,
) -> None:
    tmpl = (SKILL_DIR / "templates" / "AGENTS.md.tmpl").read_text()
    out = ws / "extracted"

    # Extract kernel load/entry if present
    k_load, k_entry = "unknown", "unknown"
    kh = out / "kernel_header.txt"
    if kh.is_file():
        txt = kh.read_text()
        ml = re.search(r"Load Address:\s*(0x[0-9A-Fa-f]+)", txt)
        me = re.search(r"Entry Point:\s*(0x[0-9A-Fa-f]+)", txt)
        if ml:
            k_load = ml.group(1)
        if me:
            k_entry = me.group(1)

    parts = sorted(p.name for p in (out / "partitions").glob("*.bin")) if (out / "partitions").is_dir() else []
    jffs2 = sorted(p.name for p in (out / "jffs2").iterdir() if p.is_dir()) if (out / "jffs2").is_dir() else []
    apps = sorted(p.name for p in (out / "apps").iterdir() if p.is_dir()) if (out / "apps").is_dir() else []

    boots = []
    for p in sorted(out.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        if is_boot_script(out, p):
            boots.append(f"- `extracted/{p.relative_to(out)}` ({p.stat().st_size} bytes)")

    names_str = ", ".join(f"`{t.name}`" for t in targets) if targets else "(none)"
    if mode == "full" and (ws / "decompiled").is_dir():
        artifact_dirs = (
            f"- `decompiled/` — Pre-decompiled Ghidra C + TSV indexes (`index.tsv`, `symbols.tsv`, `strings.tsv`, `xrefs.tsv`) for: {names_str}\n"
            f"- `indexes/` — String indexes for raw blobs (`vmlinux.bin`, bootloader/env partitions) and ELF fallback"
        )
        primary_cmds = (
            "\n# 2. Batch-fetch exact decompiled C for MULTIPLE functions in one call (~20 ms, zero JVM!)\n"
            "uv run scripts/fw_query.py decompile <prog> func1 func2 func3 ...\n\n"
            "# 3. Query incoming/outgoing call & data xrefs\n"
            "uv run scripts/fw_query.py xrefs <prog> <sym_or_addr> [--direction to|from|both]\n"
        )
    else:
        artifact_dirs = (
            f"- `indexes/` — Lightweight `symbols.txt`, `strings.txt`, and `sections.txt` for: {names_str}, plus raw blobs (`vmlinux.bin`, bootloader/env partitions)"
        )
        primary_cmds = (
            "\n# 2. Optional on-demand decompilation (uses radare2 + r2ghidra if installed)\n"
            "uv run scripts/fw_query.py decompile <elf_basename_or_path> func1 func2 ...\n"
        )

    if has_ref_sdk:
        ref_sdk_section = (
            "\n## Indexed Reference Realtek SDK (`ref_sdk/` + `scripts/sdk_query.py`)\n"
            "A cached sparse checkout of Realtek's SDK (`dms-1250-oss-release`, `sdk/sdk_rtk_switch/rtk-sdk`) "
            "and multi-chip SQLite index (`ref_sdk_index.sqlite`: `maple`/RTL838x, `cypress`/RTL839x, `longan`/RTL930x, "
            "`mango`/RTL931x) are symlinked here. Queries auto-filter using `extracted/chip_family.txt` "
            f"(currently `{chip_family}`); override with `--chip maple|cypress|longan|mango|all`:\n\n"
            "```bash\n"
            "python3 scripts/sdk_query.py chips                                  # Active chip & per-chip counts\n"
            "python3 scripts/sdk_query.py [--chip FAM] reg <NAME_OR_0xOFFSET>    # Regs, bitfields [msb:lsb], word stride\n"
            "python3 scripts/sdk_query.py [--chip FAM] define <MACRO_OR_ENUM>    # #defines & enums (chip + common)\n"
            "python3 scripts/sdk_query.py [--chip FAM] func <FUNC_REGEX>         # C function locations (file:start-end)\n"
            "python3 scripts/sdk_query.py [--chip FAM] show-func f1 f2 ...       # Print SDK C function bodies\n"
            'python3 scripts/sdk_query.py [--chip FAM] search "<regex>"          # Chip-scoped search (rg or Python)\n'
            "```\n\n"
            "> **Reference-only guardrail**: `ref_sdk/` comes from a *different* switch board (DMS-1250). "
            "Use it for SoC register maps, bitfield semantics, and SDK driver patterns — **never** trust "
            "board-specific values (GPIO pins, I2C addresses, LED masks, port counts, HWP profiles) without "
            "verifying them against the target firmware binary and `extracted/board_info.md`.\n"
        )
    else:
        ref_sdk_section = ""

    rendered = (
        tmpl.replace("{{FIRMWARE_NAME}}", fw_name)
        .replace("{{FIRMWARE_SIZE}}", f"{fw_size / (1024 * 1024):.1f} MiB")
        .replace("{{TARGET_ARCH}}", target_arch)
        .replace("{{CHIP_FAMILY}}", chip_family)
        .replace("{{KERNEL_LOAD}}", k_load)
        .replace("{{KERNEL_ENTRY}}", k_entry)
        .replace("{{PARTITION_LIST}}", ", ".join(f"`{n}`" for n in parts) or "none")
        .replace("{{JFFS2_LIST}}", ", ".join(f"`{n}/`" for n in jffs2) or "none")
        .replace("{{APPS_LIST}}", ", ".join(f"`{n}/`" for n in apps) or "none")
        .replace("{{ARTIFACT_DIRS}}", artifact_dirs)
        .replace("{{BOARD_IDENTITY}}", board_summary)
        .replace("{{BOOT_SCRIPTS}}", "\n".join(boots) or "- None detected")
        .replace("{{PRIMARY_COMMANDS}}", primary_cmds)
        .replace("{{REF_SDK_SECTION}}", ref_sdk_section)
    )
    (ws / "AGENTS.md").write_text(rendered)
    print(f"[+] Wrote {ws / 'AGENTS.md'} (mode={mode})")


def main() -> None:
    ap = argparse.ArgumentParser(description="Set up a portable Realtek / embedded Linux firmware RE workspace")
    ap.add_argument("firmware", type=Path, help="Path to firmware image (.bin)")
    ap.add_argument("target_dir", type=Path, help="Output workspace directory")
    ap.add_argument("--mode", choices=("auto", "fast", "full"), default="auto")
    ap.add_argument("--chip", choices=("auto", "maple", "cypress", "longan", "mango", "all"), default="auto", help="Override detected Realtek chip family")
    ap.add_argument("--install-tools", action="store_true", help="Install missing RE tools user-locally")
    ap.add_argument("--tools-cache", type=Path, default=DEFAULT_CACHE, help="User-local tool cache directory")
    ap.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_ROOT, help="Path to tools repository root")
    ap.add_argument("--modules-only", action="store_true", help="Only index kernel modules (.ko) in full mode")
    ap.add_argument("--max-ghidra-mb", type=float, default=12.0, help="Skip ELFs larger than this MiB in full mode")
    ap.add_argument("--max-ghidra-apps", type=int, default=3, help="Max auto-selected userspace apps in full mode")
    ap.add_argument("--binaries", nargs="*", help="Explicit list of ELF filenames/paths to index")
    ap.add_argument("--keep-project", action="store_true", help="Keep ghidra_proj/ after export (uses extra disk)")
    ap.add_argument("--skip-unpack", action="store_true", help="Reuse existing extracted/ directory")
    ap.add_argument("--no-ref-sdk", action="store_true", help="Skip cloning/linking the reference Realtek SDK")
    ap.add_argument("--ref-sdk-url", default=DEFAULT_REF_SDK_URL, help="Git URL for the reference Realtek SDK repo")
    args = ap.parse_args()

    fw = args.firmware.resolve()
    ws = args.target_dir.resolve()
    cache = args.tools_cache.expanduser().resolve()
    tools_root = args.tools_dir.resolve()

    if not fw.is_file():
        print(f"[-] Firmware file not found: {fw}", file=sys.stderr)
        sys.exit(1)

    if args.install_tools:
        install_radare2(cache)
        if args.mode in ("full", "auto") and (args.mode == "full" or (host_arch() == "x86_64" and total_ram_mb() >= 4096)):
            install_ghidra_and_jdk(cache)

    ws.mkdir(parents=True, exist_ok=True)
    fw_copy = ws / fw.name
    if not fw_copy.exists():
        shutil.copy2(fw, fw_copy)

    if not args.skip_unpack:
        unpack_firmware(fw, ws, tools_root)

    target_arch = detect_target_arch(ws)
    chip_family = detect_chip_family(ws, args.chip)
    board_summary = generate_board_info(ws, chip_family, target_arch)

    # Copy unified query helper into workspace
    scripts_dir = ws / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(Path(__file__).resolve().parent / "fw_query.py", scripts_dir / "fw_query.py")
    (scripts_dir / "fw_query.py").chmod(0o755)

    # Pick mode
    mode = args.mode
    if mode == "auto":
        gdir = find_ghidra(cache)
        if gdir and find_java_25(cache) and ghidra_decompiler_exists(gdir) and total_ram_mb() >= 4096:
            mode = "full"
        else:
            mode = "fast"
    print(f"[*] Using mode: {mode} (host={host_arch()}, RAM={total_ram_mb()} MiB, target={target_arch}, chip={chip_family})")

    # Include rtk.ko and top userspace apps in instant text indexes
    idx_targets = select_key_binaries(
        ws,
        modules_only=False,
        max_mb=max(args.max_ghidra_mb, 16.0),
        explicit=args.binaries,
        include_rtk=True,
        max_apps=12,
    )
    build_text_indexes(ws, idx_targets)

    ghidra_targets = select_key_binaries(
        ws,
        args.modules_only,
        args.max_ghidra_mb,
        args.binaries,
        include_rtk=False,
        max_apps=args.max_ghidra_apps,
    )
    effective_mode = "fast"
    if mode == "full":
        ok = run_ghidra_full(ws, ghidra_targets, cache, args.keep_project)
        effective_mode = "full" if ok else "fast"
        if not ok:
            print("[!] Falling back to fast mode.")

    has_ref_sdk = False
    if not args.no_ref_sdk:
        has_ref_sdk = setup_ref_sdk(ws, cache, args.ref_sdk_url)

    active_targets = ghidra_targets if effective_mode == "full" else idx_targets
    render_agents_md(
        ws,
        fw.name,
        fw.stat().st_size,
        effective_mode,
        active_targets,
        board_summary,
        chip_family=chip_family,
        target_arch=target_arch,
        has_ref_sdk=has_ref_sdk,
    )
    print(f"\n[+] Firmware workspace ready at {ws} (mode={effective_mode})")


if __name__ == "__main__":
    main()
