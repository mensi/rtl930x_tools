# RTL930x Tools

This repository contains a collection of utility scripts for working with firmware and binaries associated with Realtek RTL930x-based network switches. 

## Generic Scripts

### `extract_kernel.py`

Can be used to extract the kernel and root filesystem by looking for the custom U-Boot header magic `0x93000000` which binwalk does not seem
to reliably detect. Run this first to get the kernel image and rootfs.

### `kernel_partitions.py`

This script attempts to extract the partition layout from the kernel image. This is mostly useful if you do not already have the
exact partition layout from a serial console.

### `parse_hwp.py`

Attempts to extract the hardware profiles from the `rtcore.ko` kernel module. This can be useful for determining the
proper values for a device tree.

## `imi` Firmware

Quite a few devices using RTL930x chips from China seem to be using the `imi`-firmware, i.e. the main app binary is called `imi`.
Such devices can usually be spotted by the extraction of `/mnt/switch.tar.gz` on their serial console at boot, or by the fact
the web interface expects a `switch.tar.gz` file for firmware updates.

The `imi-firmware` folder has further scripts specific to that firmware.

## AI Skills

### `skills/firmware-env-setup/`

Agent skill for setting up a self-contained reverse-engineering workspace (unpacked kernel, initramfs, MTD partitions, JFFS2/SquashFS, nested archives, optional HWP profiles, multi-chip reference Realtek SDK via `sdk_query.py` covering `RTL838x`/`RTL839x`/`RTL930x`/`RTL931x`, RE indexes/pre-decompiled C, unified arch-aware `fw_query.py` CLI, and generated `AGENTS.md`) for Realtek switch and generic embedded Linux firmware images on generic Linux (including Raspberry Pi OS / `aarch64`).

- [SKILL.md](skills/firmware-env-setup/SKILL.md) — Usage, modes (`fast` / `full` / `auto`), multi-chip detection (`--chip`), optional cached/indexed reference SDK (`--no-ref-sdk` to skip), ARM64 notes, and setup procedure
- [BENCHMARK.md](skills/firmware-env-setup/BENCHMARK.md) — Blinded toolchain benchmark (`radare2`+`r2ghidra`, `pyghidra`, Ghidra pre-decompiled export, `capstone`+Python, refined `fw_query.py`, and 3-arm `dms-1250-oss-release` reference SDK benchmark)

### `skills/firmware-re/`

Companion agent skill for fast, accurate hardware reverse engineering inside a workspace created by `firmware-env-setup` (board-identity-first workflow, multi-layer tracing across chip families and firmware layouts, `fw_query.py` / multi-chip `sdk_query.py` idioms, and verification guardrails).

- [SKILL.md](skills/firmware-re/SKILL.md) — Reverse-engineering workflow and guardrails


