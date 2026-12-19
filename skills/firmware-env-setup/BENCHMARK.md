# Firmware RE Toolchain Benchmark (`ZX-SW82TS-L2P.bin`)

This document summarizes the empirical, blinded benchmark used to choose the tooling, workspace layout, and `AGENTS.md` workflow for `skills/firmware-env-setup/`.

## Experimental Setup

- **Target firmware**: `ZX-SW82TS-L2P.bin` (32 MiB Realtek RTL930x flash dump, MIPS 32-bit Big-Endian Linux 3.18.24).
- **Shared base unpack** (8.8 s, 130 MiB):
  - Decompressed `vmlinux.bin` (9.4 MB, `load=0x80000000`, `entry=0x803169a0`)
  - Extracted embedded CPIO initramfs (337 entries via pure-Python extractor)
  - Split 7 MTD partitions (`LOADER`, `BDINFO`, `SYSINFO`, `JFFS2_CFG`, `JFFS2_LOG`, `RUNTIME`, `RUNTIME2`)
  - Extracted JFFS2 partitions (`jefferson`), nested archives (`switch.tar.gz`, `lighttpd.tar`), and HWP profiles (`hwp_profiles.c`)
  - Inventoried 86 ELFs in `extracted/inventory.md`
- **Target prompt (identical across all 6 trials)**:
  > *How is the external I2C watchdog set up in the firmware in ZX-SW82TS-L2P.bin? Provide: (1) which binary/module(s) and function(s)/addresses handle it, (2) the I2C bus/GPIO pins (including direction/data registers if bit-banged) and slave address(es), (3) the complete register map with offsets, read/write values, and meanings, (4) the initialization and configuration sequence (including probe/ID check and enable/disable behavior), and (5) how and how often it is periodically serviced (mechanism, interval, write sequence, error/retry behavior). Cite exact file paths, addresses, constants, and concise code/assembly evidence from the firmware.*
- **Subagent model**: `Gemini Helium (High)` (chosen intentionally over larger orchestrator models to surface tooling and prompt weaknesses sharply).
- **Blinding & spoiler control**:
  - Every trial lived in an isolated temporary directory containing only `ZX-SW82TS-L2P.bin`, `extracted/`, generic extraction scripts (`extract_kernel.py`, `kernel_partitions.py`, `parse_hwp.py`), its variant-specific tooling/indexes, and a neutral ~3.7 KB `AGENTS.md` with zero watchdog hints.
  - `imi-firmware/uboot_boot.py` (which contains a hard-coded MCU watchdog disable sequence) was **strictly excluded** from all trial directories.
  - Every subagent's full transcript (`transcript_full.jsonl`) was audited afterward; **all 6 trials passed with zero blinding violations**.
- **Indexed binary set (neutral selection, 11 ELFs)**:
  - All 7 vendor kernel modules: `inos_ifksdk.ko`, `reset.ko`, `i2c-poe.ko`, `i2c-encyt.ko`, `i2c-ddm.ko`, `i2c-rtc.ko`, `system_gpio.ko`
  - Realtek core switch modules: `rtcore.ko`, `rtdrv.ko`
  - Main userspace switch daemons: `imi`, `nsm`
- **Host hardware**: Linux `x86_64`, 2 vCPUs, 15 GiB RAM.

## Verified Ground Truth Summary

Direct inspection of `imi`, `i2c-poe.ko`, `rtcore.ko`, and `swinfo.txt` confirmed:
- **Path**: `imi` (`imi_mcu_watchdog_*`, initialized by `imi_cli_init` call at `0x004e2eac` -> `imi_mcu_watchdog_cli_init` @ `0x004e0fa8`) -> `/dev/poe` (`c 253 0`, `i2c-poe.ko`) -> `rtcore.ko` software bit-banged I2C (`i2c_interface_id = 2`, `device_id = 3`, `clk_freq = 0` [`I2C_CLK_STD_MODE`], `scl_delay = 5`, `mem_addr_width = 1`, `data_width = 1`, `read_type = 0`).
- **Pins & MMIO**: `swinfo.txt` sets `port_type:51`, leaving `i2c-poe.ko` defaults active: **SCL = GPIO 3** (Port A, bit 3), **SDA = GPIO 4** (Port A, bit 4) via `0xb8003308` (direction, `1`=out) and `0xb800330c` (data).
- **Slave addresses**: 8-bit `0xde` (7-bit `0x6f`, ID reg `0xfd == 0x91`) primary; 8-bit `0xdc` (7-bit `0x6e`, ID reg `0x66 == 0x91`) fallback. Up to 5 probes each, `usleep(200000)` between misses.
- **Key registers**: `0x01`/`0x02` (CPU temp sign/mag), `0x03`/`0x04` (system temp sign/mag), `0x09` (`0x4f` unlock prefix), `0x0a` (`0x4f` open, `0x3f` close, `0x55` reboot), `0x0b` (`0xee` keepalive), `0x50` (factory time-limit status), `0x55` (`0x4f`) / `0x56` (days, password `"Hs@25ltd"`), `0xfa`/`0x64` (fan control: `0x4f`=auto, `0x5f`=force-on, `0x40`=force-off), `0xfb`/`0x65` (fan status), `0xfd`/`0x66` (`0x91` ID), `0xfe`/`0x67` (capability flags: bits 5:0 temp, bit 6 fan, bit 7 time-limit).
- **Servicing**: `thread_add_timer` every **2 seconds** (`imi_mcu_watchdog_interval_timer` @ `0x004dfd2c`); checks time limit every 1800 ticks (1 h); stops on `reboot_flag != 0`; auto-reopens after `close_count > 10` (11 ticks = 22 s) once `/home/boot_ok` exists; calls `imi_mcu_watchdog_keepalive()` (`0x0b = 0xee`) with no retry or error check (`imi_hasivo_poe_write_register` unconditionally returns `0`).
- **Secondary / unrelated handlers**: `imi_mcu_fiber_watchdog` (`0x9c`/`0x4e`, 1 s timer) is gated off on `port_type:51` (`sal_port_type_get()==3 && sal_led_type_get()==0`); internal SoC watchdog uses `0xb8003260`/`0xb8003268`.

## Scoring Rubric (100 Points)

- Component/binary & function/address attribution: **20 pts**
- I2C transport, GPIO pins, MMIO registers & slave addresses: **20 pts**
- Complete & accurate MCU register map: **25 pts**
- Initialization, probe, config & enable/disable sequence: **15 pts**
- Periodic servicing mechanism, interval & error/retry behavior: **20 pts**
- Deductions for factual errors or unverified claims.

## Results

Token counts are parsed directly from each subagent's `transcript.jsonl` (`input_tokens` = uncached input, separate from `cache_read_tokens`; `total_input = input_tokens + cache_read_tokens`).

| Trial | Fidelity | Setup Time | Extra Disk | Wall Time | Turns | Tool Calls | Uncached In | Cache Read | Total Input | Output | Blinding |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **R1 V1: `radare2` + `r2ghidra`** | 97/100 | **8.8 s** | **0 MiB** | 182 s | 34 | 33 | 190,296 | 3,157,924 | 3,348,220 | 32,527 | clean |
| **R1 V2: Ghidra `pyghidra`** | 93/100 | 347.1 s | 227 MiB | 240 s | 35 | 34 | **151,492** | 1,999,628 | 2,151,120 | 29,806 | clean |
| **R1 V3: Ghidra pre-decompiled** | 94/100 | 793.4 s | 56 MiB | 204 s | 55 | 54 | 188,897 | 4,272,091 | 4,460,988 | 27,941 | clean |
| **R1 V4: `capstone` + `objdump`** | 88/100 | 9.1 s | 12 MiB | 192 s | 46 | 45 | 218,341 | 4,593,536 | 4,811,877 | 29,794 | clean |
| **R2 `r2-ghidra-indexed`** | **100/100** | 793.7 s | 60 MiB | **128 s** | **20** | **31** | 152,481 | **1,314,225** | **1,466,706** | **25,554** | clean |
| **R2 `r2-lightweight`** | **99/100** | **9.1 s** | **12 MiB** | 172 s | 26 | 53 | 257,074 | 3,311,652 | 3,568,726 | 29,330 | clean |

### Notes on Round 1 Score Deductions
- **V1 (`97/100`)**: Missed only minor gating condition for the secondary fiber MCU (`port_type==3 && led_type==0`) and `poe_led_set` on `0xdc`.
- **V2 (`93/100`)**: Omitted `0x55`/`0x56` factory time-limit write registers (−4) and fiber MCU gating (−2), minor detail gaps (−1).
- **V3 (`94/100`)**: Omitted secondary fiber MCU watchdog (−4), typo on `imi_cli_init` call site (`0x004e2cc0` instead of `0x004e2eac`, −2).
- **V4 (`88/100`)**: **Swapped `clk_freq` and `scl_delay`** (`clk_freq=5, scl_delay=0` instead of `0` and `5`, −8) due to guessing stack struct offsets without DWARF verification; omitted `0x55`/`0x56` (−4).

## Key Engineering Insights

1. **Why `radare2` + `r2ghidra` replaced `rizin` + `rz-ghidra`**:
   - Rizin's static Linux release (`v0.9.1`) is linked against musl with `stub_dlopen` and cannot load dynamic `.so` plugins, and `rz-ghidra` (`v0.9.0`) ships no prebuilt Linux binaries (source-only build).
   - `radare2` 6.2.6 + `r2ghidra` 6.2.6 ship prebuilt binaries for **both `amd64` and `arm64`**, making them dramatically better for portable / Raspberry Pi setups without root.
   - Note that on MIPS BE `.ko` relocatable objects, `r2ghidra`'s `pdg` still displays `(*NULL)(...)` for unresolved `R_MIPS_HI16`/`LO16` calls, whereas Ghidra 12.2 resolves every call, global, string, and DWARF struct cleanly.
2. **Why Round 1 V1 bypassed `r2`**: Because `imi`, `i2c-poe.ko`, and `rtcore.ko` are unstripped (with DWARF debug info in `.ko` modules), the V1 subagent relied directly on `mips-linux-gnu-nm`, `objdump -dr`, and `readelf -wi` rather than `r2`.
3. **Why Round 1 V3 burned 55 turns despite pre-decompiled C**: Calling `rg` on `index.tsv` and then `read_file` on `chunk_*.c` separately doubled the turn count, inflating `cache_read_tokens` to 4.27M.
4. **Why batch-first `fw_query.py` won decisively in Round 2**:
   - Combining V3's zero-JVM pre-decompiled export with V2's batched multi-function fetching (`fw_query.py decompile <prog> f1 f2 ...`) plus `search`, `xrefs`, `data`, and typedef-following `dwarf` cut turns from **55 -> 20 (−64%)**, wall-clock time from **204 s -> 128 s (−37%)**, total input tokens from **4.46M -> 1.47M (−67%)**, and hit **100/100** fidelity.
   - Adding the exact same `fw_query.py` (`dwarf` + `data` + batched `disasm`) to the zero-Ghidra lightweight setup raised fidelity from **88/100 -> 99/100** (eliminating the `clk_freq`/`scl_delay` struct swap), cut turns from **46 -> 26 (−43%)**, and cut total input tokens by **26%** — with **9.1 s setup** and **12 MiB** extra disk.
5. **Cross-architecture / Raspberry Pi portability**:
   - Ghidra 12.2 requires **JDK 25+** and ships prebuilt native decompiler binaries for `linux_x86_64` and `win_x86_64` only (not `linux_arm_64`).
   - Supporting both `full` (Ghidra pre-decompiled export + `fw_query.py`) and `fast` (lightweight indexes + `fw_query.py` + optional `radare2`/`r2ghidra`) gives optimal results on both x86_64 workstations and bare ARM64 hosts like Raspberry Pi OS.
6. **Ghidra per-binary export time breakdown** (17,460 functions exported, 4 failures = 99.98% success):
   - All 7 vendor `.ko` modules combined: **34.3 s** (`inos_ifksdk.ko`: 22.1 s, `i2c-ddm.ko`: 7.0 s, `i2c-encyt.ko`: 2.0 s, others: ≤1.0 s each)
   - `rtcore.ko` + `rtdrv.ko`: **13.1 s**
   - `imi` (3,907 funcs): **219.8 s**
   - `nsm` (10,674 funcs): **173.0 s**
   - Users can pass `--modules-only` to finish `full` mode in ~1–2 minutes when analyzing vendor kernel modules first.

## Reference SDK Benchmark (`dms-1250-oss-release`)

To test whether bundling a reference Realtek SDK checkout improves accuracy and efficiency on SDK-heavy RTL930x tasks, we ran a blinded 3-arm benchmark using `Gemini Helium (High)` on a switch-port LED register question against `ZX-SW82TS-L2P.bin` (`rtk.ko` + `extracted/hwp_profiles.c`).

### Clone & Index Footprint

- **Full shallow clone** (`git clone --depth 1`): 45.0 s, **1.1 GiB** (72,318 files)
- **Sparse checkout** (`sdk/sdk_rtk_switch/rtk-sdk` only via `--filter=blob:none --sparse`): **6.43 s**, **104 MiB** (1,489 files; 83 MiB working tree)
- **SQLite index** (`scripts/sdk_index.py`, pure Python stdlib): **0.73 s**, **9.41 MiB** (`1,308` Longan registers, `5,639` bitfields, `37,411` `#define`/enum entries, `12,410` C functions)

### 3-Arm Blinded Results (RTL9302D Switch Port LEDs)

| Arm | Workspace Size | Fidelity | Init / MMIO / Mask / Port | Wall Time | Turns | Tool Calls | Errors | Uncached In | Cache Read | Total Input | Output | Blinding |
| :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **A1: `no-sdk`** | 176 MB | 75/100 | 19 / 30 / 6 / 20 | 374.0 s | 37 | 69 | 6 | 254,303 | 5,034,465 | 5,288,768 | 48,934 | clean |
| **A2: `raw-sdk`** | 259 MB | **96/100** | 19 / 30 / 28 / 19 | 355.0 s | 29 | 92 | 10 | **247,285** | 3,810,841 | 4,058,126 | 47,984 | clean |
| **A3: `indexed-sdk`** | 269 MB | 95/100 | 19 / 28 / 28 / 20 | **311.0 s** | **26** | 96 | **5** | 255,686 | **3,436,905** | **3,692,591** | **40,860** | clean |

### Why We Integrated Cached Sparse + Indexed SDK
- **Decisive accuracy win**: Having Longan register definitions and HWP profile comments raised fidelity by **+20–21 pts** (75 -> 95–96/100) — primarily decoding the 12-bit LED mask bits (6/30 -> 28/30), which are opaque integers without SDK references.
- **Efficiency win from indexing (`A3` vs `A1`)**: **−30% turns** (37 -> 26), **−30% total input tokens** (5.29M -> 3.69M), **−32% cache read**, **−17% output tokens**, and **−17% wall time** (374 s -> 311 s). Compared to raw SDK search (`A2`), indexing saved an extra ~9% total input, −15% output, and −44 s wall time while cutting tool errors in half (10 -> 5; 4 of A3's 5 errors were a single missing `cd` on turn 1).
- **Fixes incorporated from audit**: Added inline word-stride calculation (`N/word -> addr=0xXXXX+4*(idx//N), lsb=B*(idx%N)`) to `sdk_query.py reg` (preventing A3's −2 slip reporting base `0xCC04`/`0xCC34` instead of word-1 `0xCC08`/`0xCC38`), added a `cd <workspace>` / `--workspace` reminder in `AGENTS.md.tmpl`, and added an explicit DMS-1250 reference-only guardrail.
