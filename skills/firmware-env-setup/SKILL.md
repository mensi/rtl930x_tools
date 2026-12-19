---
name: firmware-env-setup
description: >-
  Sets up a self-contained reverse-engineering workspace for Realtek switch firmware images
  (RTL838x/maple, RTL839x/cypress, RTL930x/longan, RTL931x/mango) and generic embedded Linux
  switch dumps (unpacking kernel, initramfs, MTD partitions, JFFS2/SquashFS, nested archives,
  optional hardware profiles, multi-chip reference SDK index, RE indexes/decompiled C, unified
  query helper, and generated AGENTS.md). Use this skill when the user asks to prepare, unpack,
  or set up an environment for analyzing switch firmware dumps.
---

# Realtek Switch Firmware Environment Setup

Prepares a portable, self-contained reverse-engineering workspace for Realtek switch (`RTL838x`/`maple`, `RTL839x`/`cypress`, `RTL930x`/`longan`, `RTL931x`/`mango`) and generic embedded Linux firmware images on any Linux host (Debian/Ubuntu `x86_64`, bare Raspberry Pi OS `aarch64`, etc.). See [BENCHMARK.md](./BENCHMARK.md) for the empirical comparison that selected this dual-mode design.

## Setup Modes

| Mode | Best For | Setup Time (typical 32 MiB image) | Extra Disk | Query Quality & Cost |
| :--- | :--- | ---: | ---: | :--- |
| **`fast`** | Raspberry Pi / ARM64, <4 GiB RAM, quick triage | ~9 s | ~12 MiB | Lightweight `indexes/` + `fw_query.py` (`search`, `data`, `dwarf`, `disasm`, optional `r2ghidra`). **99/100** fidelity in benchmark. |
| **`full`** | `x86_64` with ≥4 GiB RAM, deep multi-session RE | ~2–13 min (depends on `--modules-only` / binary size) | ~56 MiB (`decompiled/`) | Everything in `fast` plus one-time Ghidra headless analysis + chunked C/TSV export for **~20 ms, zero-JVM** `fw_query.py decompile` & `xrefs`. **100/100** fidelity, **−59% tokens** vs `fast`. |
| **`auto`** (default) | General use | — | — | Picks `full` when Ghidra + JDK 25+ + native decompiler exist and host has ≥4 GiB RAM; otherwise `fast`. |

## Prerequisites

- **Python**: [`uv`](https://docs.astral.sh/uv/) (recommended; PEP 723 dependencies install automatically). Without `uv`, create a venv with `python3 -m venv .venv && .venv/bin/pip install pyelftools jefferson capstone pyghidra`.
- **Optional OS packages** (helpful when available, not strictly required — the script has pure-Python CPIO, string/symbol, DWARF, and `capstone` disassembly fallbacks):
  - Architecture-appropriate `binutils` (e.g., `binutils-mips-linux-gnu`, `binutils-mipsel-linux-gnu`, `binutils-arm-linux-gnueabihf`, `binutils-aarch64-linux-gnu`) for `-drl` relocation & DWARF line output
  - `squashfs-tools` (`unsquashfs`, needed if the firmware contains a SquashFS partition)
  - `file`
- **User-local RE tools** (`--install-tools` installs under `$RTK_RE_TOOLS_DIR`, falling back to `$RTL930X_RE_TOOLS_DIR` or `~/.local/opt/fw-re/` — no root required):
  - `radare2` 6.2.6 + `r2ghidra` 6.2.6 (prebuilt for **both** `amd64` and `arm64`, extracted via `dpkg-deb -x`)
  - Temurin JDK 25 (`x64` and `aarch64`) + Ghidra 12.2 (for `full` mode)
- **Cached multi-chip reference Realtek SDK** (enabled by default; requires `git` and internet on first run, otherwise skips cleanly with a warning):
  - Sparse checkout of [`dms-1250-oss-release`](https://github.com/ddejean/dms-1250-oss-release.git) (`sdk/sdk_rtk_switch/rtk-sdk` only, ~104 MiB vs 1.1 GiB full clone) cached once under `$RTK_RE_TOOLS_DIR/ref-sdk/dms-1250-rtk-sdk`
  - Pure-Python stdlib SQLite index (`ref_sdk_index.sqlite`, built by `scripts/sdk_index.py`, schema v2) indexing **all 4 chip families** present in `src/hal/chipdef/` (`maple`/RTL838x, `cypress`/RTL839x, `longan`/RTL930x, `mango`/RTL931x): registers, bitfields, `#define`/enum constants, and C functions
  - Symlinked into each workspace as `ref_sdk/` + `ref_sdk_index.sqlite`, with `scripts/sdk_query.py` copied alongside `fw_query.py` (auto-filters using `extracted/chip_family.txt`, override via `--chip`; pass `--no-ref-sdk` to skip)

### What Gets Unpacked & Detected Generically
- **Kernel & initramfs**: tries `extract_kernel.py` if present, then falls back to scanning Realtek (`0x93000000`/`0x93100000`/`0x83900000`/`0x83800000`) and standard U-Boot (`0x27051956`) uImage headers (`none`/`gzip`/`bzip2`/`lzma`), and extracts uncompressed, `gzip`, `xz`, or `bzip2` embedded CPIO initramfs archives.
- **Partitions & filesystems**: uses `kernel_partitions.py` when applicable; otherwise scans the raw dump directly for SquashFS and JFFS2 images. Unpacks nested tar archives into `extracted/apps/` if any exist.
- **Chip family & arch**: detects target CPU/bit-width/endianness from ELFs and detects SoC family (`maple`/`cypress`/`longan`/`mango`) from HWP profiles, uImage magic, env/metadata files, or kernel/module strings (saved to `extracted/chip_family.txt`).
- **Key binaries**: auto-selects unique `*.ko` modules plus top custom userspace executables ranked by switch/hardware markers, symbols, and size (excluding shared libraries and standard POSIX/system utilities).

### Raspberry Pi OS (`aarch64`) Notes
- `fast` mode works out of the box on bare Raspberry Pi OS (`arm64`) with zero Java or Ghidra needed.
- Ghidra 12.2 ships prebuilt native decompiler binaries for `linux_x86_64` and `win_x86_64` only (not `linux_arm_64`). If you want `full` mode on `aarch64`, build the native decompiler binary once after installing Ghidra:
  ```bash
  sudo apt-get install -y build-essential bison flex zlib1g-dev
  cd ~/.local/opt/fw-re/ghidra/Ghidra/Features/Decompiler/src/decompile/cpp
  make -j$(nproc) decompile
  mkdir -p ../../os/linux_arm_64
  cp decompile ../../os/linux_arm_64/decompile
  ```
- `setup_firmware_env.py` automatically caps Ghidra's JVM `MAXMEM` to ~45% of host RAM (clamped to `1024M`–`4096M`) and bounds `-max-cpu`.

## Procedure

1. **Choose the right mode and run the setup script** (add `--install-tools` on a fresh machine):
   - Use **`--mode auto`** (default) or **`--mode full`** on `x86_64` with ≥4 GiB RAM when Ghidra + JDK 25+ are installed and you expect multi-question or deep RE (~1–13 min setup, **100/100** fidelity, **−59% to −74% tokens** vs `fast` mode).
   - Use **`--mode fast`** on Raspberry Pi / ARM64, <4 GiB RAM, or quick one-off triage (~9 s setup, **99/100** fidelity).
   - Use **`--modules-only`** with `--mode full` to pre-decompile only kernel modules in ~2 min.
   ```bash
   # Auto-pick (full when Ghidra + JDK 25+ + >=4 GiB RAM are available, else fast)
   uv run skills/firmware-env-setup/scripts/setup_firmware_env.py \
     --install-tools /path/to/firmware.bin /path/to/fw-workspace

   # Fast mode (~9 s, zero Ghidra — works anywhere including Raspberry Pi)
   uv run skills/firmware-env-setup/scripts/setup_firmware_env.py \
     --mode fast --install-tools /path/to/firmware.bin /path/to/fw-workspace

   # Upgrade an existing fast workspace to full mode (modules only = ~2 min)
   uv run skills/firmware-env-setup/scripts/setup_firmware_env.py \
     --mode full --modules-only --skip-unpack /path/to/firmware.bin /path/to/fw-workspace
   ```
   Optional flags:
   - `--chip {auto,maple,cypress,longan,mango,all}` — override auto-detected Realtek chip family.
   - `--binaries mod1.ko app1 ...` — explicitly choose which ELFs to index/decompile.
   - `--max-ghidra-mb N` — skip ELFs larger than `N` MiB during Ghidra analysis (default `12.0`).
   - `--max-ghidra-apps N` — max auto-selected userspace executables in `full` mode (default `3`).
   - `--keep-project` — keep the raw `ghidra_proj/` directory after export (otherwise removed to save disk).
   - `--tools-cache DIR` — override the user-local RE tool cache (or set `RTK_RE_TOOLS_DIR` / `RTL930X_RE_TOOLS_DIR`).
   - `--no-ref-sdk` — skip sparse-cloning/linking the cached reference Realtek SDK.
   - `--ref-sdk-url URL` — override the reference SDK git URL (default `https://github.com/ddejean/dms-1250-oss-release.git`).

2. **Inspect the generated workspace**:
   - Read `<fw-workspace>/extracted/board_info.md` (detected architecture & SoC family, separately attributed env partitions, board/version/config metadata files, and matched `hwp_profiles.c` profile if present).
   - Read `<fw-workspace>/extracted/inventory.md` to confirm kernel header, MTD partitions, extracted JFFS2/SquashFS filesystems, nested archives, boot scripts, and ELF binaries.
   - Read the discovered boot/init scripts (`etc/rc*`, `etc/inittab`, `etc/init.d/*`, etc.).

3. **Tailor `<fw-workspace>/AGENTS.md`**:
   - The script renders [templates/AGENTS.md.tmpl](./templates/AGENTS.md.tmpl) automatically including the `## Board Identity` summary.
   - Add a brief 2–4 line boot-flow summary and any image-specific quirks discovered in step 2.

4. **Verify the workspace** with one quick smoke query (then use the companion `firmware-re` skill at `skills/firmware-re/SKILL.md` for reverse-engineering tasks inside it):
   ```bash
   cd /path/to/fw-workspace
   uv run scripts/fw_query.py search "init" --limit 5
   uv run scripts/fw_query.py xrefs <elf_or_prog> <sym>
   # Full mode also supports:
   uv run scripts/fw_query.py decompile <prog> <func>
   # When ref_sdk/ is linked:
   python3 scripts/sdk_query.py chips
   python3 scripts/sdk_query.py reg LED_PORT_NUM_CTRL
   ```
   Confirm `AGENTS.md` contains no unresolved `{{...}}` placeholders and `extracted/` contains `board_info.md`, `chip_family.txt`, and `inventory.md`.
