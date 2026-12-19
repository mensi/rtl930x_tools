---
name: firmware-re
description: >-
  Guides fast, accurate, low-token hardware reverse engineering inside an unpacked Realtek
  switch (RTL838x/maple, RTL839x/cypress, RTL930x/longan, RTL931x/mango) or generic embedded
  Linux firmware workspace created by firmware-env-setup (tracing PoE, LEDs, watchdogs,
  I2C/SPI/GPIO, SerDes/PHY, fans, sensors, and board variants across userspace daemons,
  kernel modules, and switch SDK drivers). Use this skill when answering hardware or driver
  questions about an already-unpacked firmware workspace.
---

# Realtek Switch Firmware Reverse Engineering

Structured workflow for accurately tracing hardware features inside a workspace created by `firmware-env-setup` while minimizing tool calls and token usage.

## 1. Board Identity First (Prune Dead Branches Immediately)

Before disassembling anything, read `AGENTS.md`, `extracted/board_info.md`, and the discovered boot/init scripts (`etc/rc*`, `etc/inittab`, `etc/init.d/*`, etc.). Confirm:
- **Target architecture & SoC family**: check `extracted/chip_family.txt` (`maple`/RTL838x, `cypress`/RTL839x, `longan`/RTL930x, `mango`/RTL931x, or `unknown`).
- **Exact partition attribution** for any U-Boot environment or config variables (e.g., `boardmodel=`, `bootargs=`, `ethaddr=`, `ledModeInitSkip=` — never merge `strings` output across separate partitions!).
- **Board/version metadata** discovered under `extracted/` (such as `board.json`, `os-release`, `version`, `swinfo.txt`, or `*.cfg` files).
- **Hardware profiles** in `extracted/hwp_profiles.c` (when present): exact `mac_id` list, copper/fiber counts, PHYs, SerDes, and `led.descp`.
- **Config clues** in startup/switch config files (e.g., PoE port count, power budget, port modes).

Vendor firmware images often bundle code for dozens of boards — locking down the board/model selector up front prevents tracing irrelevant code paths.

## 2. Layer-by-Layer Trace Checklist

Trace the complete stack from top to bottom without skipping layers:
1. **Boot & device nodes**: init scripts -> `insmod`/`modprobe *.ko`, `mknod /dev/<name> c <major> <minor>`, daemon launch flags & config paths.
2. **Userspace daemons**: main switch/management binaries listed in `AGENTS.md` / `inventory.md` (probe loops, timers, register protocols, CLI/debug commands, config gates).
3. **Vendor kernel modules**: custom `*.ko` modules anywhere under `extracted/` (I2C/SPI/GPIO/PoE/reset/watchdog/sensor drivers).
4. **Switch SDK / core drivers**: SDK modules (e.g., `rtk.ko`, `rtcore.ko`, `rtdrv.ko`, or statically linked HAL inside the main switch binary) covering HAL dispatch, software vs hardware I2C, GPIO, and LED APIs.
5. **SoC MMIO / bus details**: register base (mapped via `ioal_init` or kernel platform definitions), register offsets, active-high/low polarity, and 7-bit vs 8-bit I2C addresses (`addr >> 1`).

## 3. High-Efficiency `scripts/fw_query.py` Idioms

Always use `fw_query.py` instead of writing ad-hoc parsing scripts or dumping raw `.txt` disassembly files into the workspace:

```bash
# 1. Cross-binary search (symbols, strings, function indexes, raw kernel/env strings)
uv run scripts/fw_query.py search "<regex>" [--programs prog1 prog2] [--limit 40]

# 2. Callers / references (uses Ghidra xrefs.tsv in full mode, fast ELF/reloc/code scan in fast mode)
uv run scripts/fw_query.py xrefs <elf_or_prog> <sym_or_0xaddr> [--direction to|from|both]

# 3a. Full mode: batch-fetch pre-decompiled C for 5-15 functions in one call (~20 ms)
uv run scripts/fw_query.py decompile <prog> func1 func2 func3 ...

# 3b. Fast mode: inspect compact call summary first, then batch-disassemble key functions (arch-aware)
uv run scripts/fw_query.py disasm <elf> func1 func2 --calls
uv run scripts/fw_query.py disasm <elf> func1 func2 [--size N] [--lines]

# 4. Decode 32-bit pointer/jump tables (endian-aware; handles ET_EXEC VAs and .ko .rel.* relocations)
uv run scripts/fw_query.py table <elf> <addr_or_sym> [--section .rodata] [--indices 50,51,52 | --count N]

# 5. Read initialized globals / .data / .rodata (hex + u32 + ASCII; ET_EXEC & .ko safe)
uv run scripts/fw_query.py data <elf> sym1 sym2 [--bytes N]

# 6. Resolve DWARF struct/enum layouts or reverse-lookup enum integer constants
uv run scripts/fw_query.py dwarf <mod.ko> <type_or_enum_regex>
uv run scripts/fw_query.py dwarf <mod.ko> --values 192,193,1271,1272,1274
```

- If an ad-hoc script is truly required, run it via `uv run --with pyelftools python3 -c ...` (never bare `python3`, which may lack `pyelftools`).
- Do **not** leave large temporary `.txt` disassembly dumps in the workspace root; pipe to `head`/`grep` or use `--calls` / targeted ranges.

### Reference Realtek SDK (`scripts/sdk_query.py`, when `ref_sdk/` is linked)

Use `sdk_query.py` (pure Python stdlib, zero external deps) before manually scanning raw SDK headers or guessing register layouts. It auto-filters by `extracted/chip_family.txt`; override with `--chip maple|cypress|longan|mango|all` (or `rtl838x`/`rtl839x`/`rtl930x`/`rtl931x`):

```bash
# Show auto-detected chip family and per-chip index counts
python3 scripts/sdk_query.py chips

# Lookup register offset, bitfields [msb:lsb], and word-stride formula
python3 scripts/sdk_query.py [--chip FAM] reg <NAME_OR_0xOFFSET>

# Search #define macros & enum constants (active chip + common headers)
python3 scripts/sdk_query.py [--chip FAM] define <MACRO_OR_ENUM>

# Find and print Realtek SDK C function bodies
python3 scripts/sdk_query.py [--chip FAM] func <FUNC_REGEX>
python3 scripts/sdk_query.py [--chip FAM] show-func func1 func2 ...

# Chip-scoped search (excludes other chip families by default; rg or pure-Python fallback)
python3 scripts/sdk_query.py [--chip FAM] search "<regex>"
```

## 4. Verification Guardrails

- **Never guess struct field offsets or SDK register/field numbers**: verify with `fw_query.py dwarf` (or cross-check sibling vendor `.ko` modules — they often contain full DWARF enums for the whole SDK!).
- **Treat `ref_sdk/` as reference-only (DMS-1250 guardrail)**: `ref_sdk/` comes from a *different* switch board (`dms-1250-oss-release`). Use it for SoC register offsets, bitfield meanings, and DAL driver logic, but **never** trust board-specific values (GPIO pins, I2C addresses, LED masks, port counts, HWP profiles) without verifying them against the target firmware binary and `extracted/board_info.md`.
- **Verify `.data` defaults**: always inspect static flags (`first.*`), default GPIO pins, device IDs, and slave addresses with `fw_query.py data`.
- **Check ISA quirks**: on MIPS targets, the instruction immediately after `j`/`jal`/`jalr`/`beq`/`bne` is a branch delay slot and `lui`+`addiu` sign-extends 16-bit immediates (e.g., `li t8, -102` = `0x9a` unsigned byte).
- **Separate active, inactive, and runtime-probed paths**: explicitly distinguish:
  1. Active code paths for this board's model/config selectors,
  2. Compiled-in but gated-off paths (and the exact gate condition), and
  3. Runtime-probed branches (e.g., multiple PSE or MCU I2C addresses tried in order) that can only be disambiguated on live hardware.
- **Cite exact evidence**: file path, function name, address/section offset, exact register/bitfield constants, and concise code/assembly excerpts.
