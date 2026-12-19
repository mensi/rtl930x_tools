#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "capstone",
#   "pyelftools",
# ]
# ///
"""
Fast, zero-JVM query helper for unpacked Realtek / embedded Linux firmware workspaces.
Supports both pre-decompiled Ghidra C workspaces (decompiled/) and lightweight
indexed workspaces (indexes/) with ELF/DWARF/jump-table/xref/disassembly helpers
and optional radare2 + r2ghidra (pdg) fallback.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection


def find_tool_cache() -> Path:
    env = os.environ.get("RTK_RE_TOOLS_DIR") or os.environ.get("RTL930X_RE_TOOLS_DIR")
    return Path(env) if env else (Path.home() / ".local" / "opt" / "fw-re")


def find_r2() -> str | None:
    cache_r2 = find_tool_cache() / "radare2" / "bin" / "r2"
    if cache_r2.is_file() and os.access(cache_r2, os.X_OK):
        return str(cache_r2)
    return shutil.which("r2") or shutil.which("radare2")


def _host_matches_machine(machine: str) -> bool:
    hm = platform.machine().lower()
    if machine == "EM_X86_64":
        return hm in ("x86_64", "amd64")
    if machine == "EM_386":
        return hm in ("i386", "i686", "x86_64", "amd64")
    if machine == "EM_AARCH64":
        return hm in ("aarch64", "arm64")
    if machine == "EM_ARM":
        return hm.startswith("arm")
    if machine == "EM_MIPS":
        return hm.startswith("mips")
    if machine == "EM_RISCV":
        return hm.startswith("riscv")
    return False


def find_objdump(machine: str = "EM_MIPS", little_endian: bool = False) -> str | None:
    cands: list[str] = []
    if machine == "EM_MIPS":
        if little_endian:
            cands.extend(["mipsel-linux-gnu-objdump", "mips-linux-gnu-objdump", "mips-elf-objdump"])
        else:
            cands.extend(["mips-linux-gnu-objdump", "mips-elf-objdump", "mipsel-linux-gnu-objdump"])
    elif machine == "EM_ARM":
        cands.extend(["arm-linux-gnueabihf-objdump", "arm-linux-gnueabi-objdump", "arm-none-eabi-objdump"])
    elif machine == "EM_AARCH64":
        cands.append("aarch64-linux-gnu-objdump")
    elif machine == "EM_RISCV":
        cands.append("riscv64-linux-gnu-objdump")
    elif machine in ("EM_X86_64", "EM_386"):
        cands.append("objdump")

    if _host_matches_machine(machine) and "objdump" not in cands:
        cands.append("objdump")
    cands.append("llvm-objdump")

    for cand in cands:
        p = shutil.which(cand)
        if p:
            return p
    return None


def find_readelf() -> str | None:
    for cand in ("mips-linux-gnu-readelf", "readelf"):
        p = shutil.which(cand)
        if p:
            return p
    return None


def search_file(path: Path, rx: re.Pattern[str], label: str, limit: int, out: list[str]) -> int:
    count = 0
    try:
        with path.open("r", errors="replace") as f:
            for lineno, line in enumerate(f, 1):
                if rx.search(line):
                    s = line.rstrip("\n")
                    if len(s) > 220:
                        s = s[:217] + "..."
                    out.append(f"{label}:{lineno}: {s}")
                    count += 1
                    if count >= limit:
                        return count
    except OSError:
        pass
    return count


def cmd_search(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    rx = re.compile(args.regex, re.IGNORECASE)
    prog_filter = set(args.programs) if args.programs else None
    per_file = args.limit
    hits: list[str] = []

    dec_dir = ws / "decompiled"
    if dec_dir.is_dir():
        for pdir in sorted(dec_dir.iterdir()):
            if not pdir.is_dir():
                continue
            if prog_filter and pdir.name not in prog_filter:
                continue
            for fn in ("index.tsv", "symbols.tsv", "strings.tsv"):
                fp = pdir / fn
                if fp.is_file():
                    search_file(fp, rx, f"decompiled/{pdir.name}/{fn}", per_file, hits)

    idx_dir = ws / "indexes"
    if idx_dir.is_dir():
        for pdir in sorted(idx_dir.iterdir()):
            if not pdir.is_dir():
                continue
            if prog_filter and pdir.name not in prog_filter:
                continue
            for fn in ("symbols.txt", "strings.txt"):
                fp = pdir / fn
                if fp.is_file():
                    if (dec_dir / pdir.name / "index.tsv").is_file():
                        continue
                    search_file(fp, rx, f"indexes/{pdir.name}/{fn}", per_file, hits)

    if not hits:
        print("No matches found.")
        return

    max_total = args.max_total
    for line in hits[:max_total]:
        print(line)
    if len(hits) > max_total:
        print(f"... ({len(hits) - max_total} more matches truncated; narrow regex or pass --programs / --max-total)")


def cmd_decompile(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    prog_dir = ws / "decompiled" / args.program
    index_fp = prog_dir / "index.tsv"

    if index_fp.is_file():
        entries: dict[str, tuple[str, int, int]] = {}
        by_addr: dict[str, tuple[str, str, int, int]] = {}
        with index_fp.open("r", errors="replace") as f:
            header = True
            for line in f:
                if header:
                    header = False
                    continue
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 6:
                    continue
                name, addr, _sz, relf, sl, el = parts[:6]
                entries[name] = (relf, int(sl), int(el))
                by_addr[addr.lower()] = (name, relf, int(sl), int(el))

        for tgt in args.targets:
            hit = None
            if tgt in entries:
                relf, sl, el = entries[tgt]
                hit = (tgt, relf, sl, el)
            elif tgt.lower() in by_addr:
                hit = by_addr[tgt.lower()]
            else:
                matches = [n for n in entries if tgt.lower() in n.lower()]
                if len(matches) == 1:
                    relf, sl, el = entries[matches[0]]
                    hit = (matches[0], relf, sl, el)
                elif len(matches) > 1:
                    print(f"// Multiple matches for {tgt!r}: {', '.join(sorted(matches)[:12])}\n")
                    continue
            if not hit:
                print(f"// Function not found in decompiled/{args.program}: {tgt}\n")
                continue
            _name, relf, sl, el = hit
            src_fp = prog_dir / relf
            lines = src_fp.read_text(errors="replace").splitlines()
            print("\n".join(lines[sl - 1 : el]))
            print()
        return

    r2 = find_r2()
    elf_path = resolve_elf_path(ws, args.program, required=False)
    if r2 and elf_path and elf_path.is_file():
        cmds = [f"s {t}; af @ {t}; ?e // === {t} ===; pdg @ {t}" for t in args.targets]
        res = subprocess.run(
            [r2, "-e", "scr.color=0", "-e", "log.level=0", "-e", "bin.relocs.apply=true", "-qc", "; ".join(cmds), str(elf_path)],
            capture_output=True,
            text=True,
        )
        print(res.stdout.rstrip())
        if res.stderr.strip():
            print(res.stderr.strip(), file=sys.stderr)
        return

    print(
        f"Error: no pre-decompiled export at {index_fp} and no radare2/r2ghidra binary found.",
        file=sys.stderr,
    )
    sys.exit(1)


def load_elf_sections(path: Path):
    f = path.open("rb")
    elf = ELFFile(f)
    is_rel = elf.header["e_type"] == "ET_REL"
    endian = ">" if not elf.little_endian else "<"
    sec_bases: dict[int, int] = {}
    sec_data: dict[int, bytes] = {}
    sec_names: dict[int, str] = {}
    sec_flags: dict[int, int] = {}
    sym_by_name: dict[str, tuple[int, int, int, int, str]] = {}
    sym_by_addr: dict[int, str] = {}
    func_ranges: list[tuple[int, int, str]] = []
    relocs: dict[tuple[int, int], tuple[int, str, object, int]] = {}

    cur = 0x10000
    for idx, sec in enumerate(elf.iter_sections()):
        sec_names[idx] = sec.name
        sec_flags[idx] = sec["sh_flags"]
        if is_rel:
            if sec["sh_flags"] & 0x2:
                sec_bases[idx] = cur
                cur = (cur + max(sec["sh_size"], 4) + 0xFFF) & ~0xFFF
            else:
                sec_bases[idx] = 0
        else:
            sec_bases[idx] = sec["sh_addr"]
        if sec["sh_type"] == "SHT_PROGBITS":
            sec_data[idx] = sec.data()
        elif sec["sh_type"] == "SHT_NOBITS":
            sec_data[idx] = bytes(sec["sh_size"])

    for sec in elf.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                if not sym.name:
                    continue
                sh = sym["st_shndx"]
                if isinstance(sh, int):
                    if is_rel:
                        # ET_REL: st_value is section-relative offset
                        sec_off = sym["st_value"]
                        addr = sec_bases.get(sh, 0) + sec_off
                    else:
                        # ET_EXEC / ET_DYN: st_value is ALREADY virtual address!
                        addr = sym["st_value"]
                        sec_off = addr - sec_bases.get(sh, 0)
                elif sh == "SHN_ABS":
                    addr = sym["st_value"]
                    sec_off = 0
                else:
                    continue
                st = sym["st_info"]["type"]
                info = (addr, sym["st_size"], sh, sec_off, st)
                sym_by_name.setdefault(sym.name, info)
                if addr and st in ("STT_FUNC", "STT_OBJECT", "STT_NOTYPE"):
                    sym_by_addr.setdefault(addr, sym.name)
                if addr and st == "STT_FUNC":
                    func_ranges.append((addr, addr + max(sym["st_size"], 4), sym.name))

    func_ranges.sort()

    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection):
            t_idx = sec["sh_info"]
            symtab = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                sym = symtab.get_symbol(r["r_info_sym"])
                sname = sym.name
                if not sname and isinstance(sym["st_shndx"], int):
                    sname = elf.get_section(sym["st_shndx"]).name
                relocs[(t_idx, r["r_offset"])] = (r["r_info_type"], sname or "", sym["st_shndx"], sym["st_value"])

    return f, elf, is_rel, endian, sec_bases, sec_data, sec_names, sec_flags, sym_by_name, sym_by_addr, func_ranges, relocs


def containing_func(func_ranges: list[tuple[int, int, str]], addr: int) -> str:
    # Binary search for last function starting <= addr
    lo, hi = 0, len(func_ranges) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e, nm = func_ranges[mid]
        if s <= addr:
            best = (s, e, nm)
            lo = mid + 1
        else:
            hi = mid - 1
    if best and addr < best[1]:
        off = addr - best[0]
        return f"{best[2]}+0x{off:x}" if off else best[2]
    if best:
        return f"{best[2]}+0x{addr - best[0]:x}?"
    return "<unknown>"


def resolve_elf_path(ws: Path, spec: str, required: bool = True) -> Path | None:
    p = Path(spec)
    if p.is_file():
        return p
    p2 = ws / spec
    if p2.is_file():
        return p2
    cands = [c for c in (ws / "extracted").rglob(spec) if c.is_file()]
    if cands:
        return cands[0]
    if required:
        print(f"Error: ELF not found: {spec}", file=sys.stderr)
        sys.exit(1)
    return None


def cmd_xrefs(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    x_fp = ws / "decompiled" / args.program / "xrefs.tsv"
    if x_fp.is_file():
        tgt = args.target.lower()
        in_hits: list[str] = []
        out_hits: list[str] = []
        with x_fp.open("r", errors="replace") as f:
            header = True
            for line in f:
                if header:
                    header = False
                    continue
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 5:
                    continue
                f_addr, f_func, t_addr, t_name, rtype = parts[:5]
                if args.direction in ("to", "both") and (tgt == t_name.lower() or tgt == t_addr.lower()):
                    in_hits.append(f"  <- {f_func} ({f_addr}) [{rtype}]")
                if args.direction in ("from", "both") and (tgt == f_func.lower() or tgt == f_addr.lower()):
                    out_hits.append(f"  -> {t_name or t_addr} ({t_addr}) [{rtype}]")

        if args.direction in ("to", "both"):
            print(f"Xrefs TO {args.target} ({len(in_hits)}):")
            for h in in_hits[: args.limit]:
                print(h)
            if len(in_hits) > args.limit:
                print(f"  ... ({len(in_hits) - args.limit} more)")
        if args.direction in ("from", "both"):
            print(f"Xrefs FROM {args.target} ({len(out_hits)}):")
            for h in out_hits[: args.limit]:
                print(h)
            if len(out_hits) > args.limit:
                print(f"  ... ({len(out_hits) - args.limit} more)")
        return

    # Fast-mode fallback: scan ELF relocations (ET_REL) or MIPS jal/j/lui+addiu/pointers (ET_EXEC)
    elf_path = resolve_elf_path(ws, args.program)
    f, _elf, is_rel, endian, sec_bases, sec_data, sec_names, sec_flags, sym_by_name, sym_by_addr, func_ranges, relocs = load_elf_sections(elf_path)
    try:
        if is_rel:
            hits = []
            for (t_idx, r_off), (rt, sn, _sh, _sv) in sorted(relocs.items()):
                if sn == args.target:
                    base = sec_bases[t_idx]
                    fn = containing_func(func_ranges, base + r_off) if (sec_flags[t_idx] & 0x4) else sec_names[t_idx]
                    hits.append(f"  <- {fn} ({sec_names[t_idx]}+0x{r_off:x}) [reloc_type={rt}]")
            print(f"Reloc xrefs TO {args.target} in {elf_path.name} ({len(hits)}):")
            for h in hits[: args.limit]:
                print(h)
            if len(hits) > args.limit:
                print(f"  ... ({len(hits) - args.limit} more)")
            return

        # ET_EXEC / ET_DYN
        if args.target in sym_by_name:
            t_addr = sym_by_name[args.target][0]
        else:
            try:
                t_addr = int(args.target, 0)
            except ValueError:
                print(f"Symbol or address not found in {elf_path.name}: {args.target}", file=sys.stderr)
                sys.exit(1)

        in_hits = []
        packed_ptr = struct.pack(f"{endian}I", t_addr)
        for idx, data in sec_data.items():
            if not (sec_flags[idx] & 0x2):
                continue
            base = sec_bases[idx]
            if sec_flags[idx] & 0x4:  # SHF_EXECINSTR
                if _elf.header["e_machine"] == "EM_MIPS":
                    hi_regs: dict[int, int] = {}
                    for i in range(0, len(data) - 3, 4):
                        w = struct.unpack_from(f"{endian}I", data, i)[0]
                        pc = base + i
                        op = w >> 26
                        if op in (2, 3):  # j / jal
                            tgt_j = ((w & 0x03FFFFFF) << 2) | (pc & 0xF0000000)
                            if tgt_j == t_addr:
                                kind = "JAL" if op == 3 else "J"
                                in_hits.append(f"  <- {containing_func(func_ranges, pc)} (0x{pc:08x}) [{kind}]")
                        elif op == 0x0F:  # lui
                            rt = (w >> 16) & 0x1F
                            hi_regs[rt] = (w & 0xFFFF) << 16
                        elif op in (0x09, 0x0D):  # addiu / ori
                            rs = (w >> 21) & 0x1F
                            if rs in hi_regs:
                                imm = w & 0xFFFF
                                eff = ((hi_regs[rs] + (imm - 0x10000 if imm & 0x8000 else imm)) & 0xFFFFFFFF) if op == 0x09 else (hi_regs[rs] | imm)
                                if eff == t_addr:
                                    in_hits.append(f"  <- {containing_func(func_ranges, pc)} (0x{pc:08x}) [ADDR]")
            else:
                pos = 0
                while True:
                    pos = data.find(packed_ptr, pos)
                    if pos == -1:
                        break
                    if pos % 4 == 0:
                        in_hits.append(f"  <- {sec_names[idx]}+0x{pos:x} (0x{base + pos:08x}) [PTR]")
                    pos += 4

        print(f"Xrefs TO {args.target} (0x{t_addr:08x}) in {elf_path.name} ({len(in_hits)}):")
        for h in in_hits[: args.limit]:
            print(h)
        if len(in_hits) > args.limit:
            print(f"  ... ({len(in_hits) - args.limit} more)")
    finally:
        f.close()


def cmd_table(args: argparse.Namespace) -> None:
    """Decode 32-bit pointer/jump tables (endian-aware) in ET_EXEC or ET_REL (.ko)."""
    ws = Path(args.workspace).resolve()
    elf_path = resolve_elf_path(ws, args.elf)
    f, _elf, is_rel, endian, sec_bases, sec_data, sec_names, _sec_flags, sym_by_name, sym_by_addr, func_ranges, relocs = load_elf_sections(elf_path)
    try:
        t_idx = None
        off = 0
        if args.target in sym_by_name:
            _a, _sz, sh, sec_off, _st = sym_by_name[args.target]
            if isinstance(sh, int) and sh in sec_data:
                t_idx, off = sh, sec_off
        elif args.section:
            for idx, sn in sec_names.items():
                if sn == args.section and idx in sec_data:
                    t_idx = idx
                    off = int(args.target, 0)
                    break
        else:
            addr = int(args.target, 0)
            for idx, data in sec_data.items():
                b = sec_bases[idx]
                if b <= addr < b + len(data):
                    t_idx, off = idx, addr - b
                    break
        if t_idx is None:
            print(f"Table target not found: {args.target}", file=sys.stderr)
            sys.exit(1)

        if args.indices:
            indices = []
            for part in args.indices.split(","):
                part = part.strip()
                if "-" in part:
                    a, b = part.split("-", 1)
                    indices.extend(range(int(a, 0), int(b, 0) + 1))
                else:
                    indices.append(int(part, 0))
        else:
            indices = list(range(args.count))

        data = sec_data[t_idx]
        base = sec_bases[t_idx]
        print(f"// Table at {sec_names[t_idx]}+0x{off:x} (va=0x{base + off:08x}) in {elf_path.name}")
        for i in indices:
            eoff = off + i * 4
            if eoff + 4 > len(data):
                print(f"  [{i:3d}] (out of section bounds)")
                continue
            val = struct.unpack_from(f"{endian}I", data, eoff)[0]
            note = ""
            if is_rel and (t_idx, eoff) in relocs:
                rt, sn, sh, sv = relocs[(t_idx, eoff)]
                target_va = (sec_bases[sh] + sv + val) if (isinstance(sh, int) and sh in sec_bases) else val
                fn = containing_func(func_ranges, target_va)
                note = f"  RELOC:{sn}+0x{val:x} -> {fn} (0x{target_va:08x})"
            elif not is_rel and val:
                fn = sym_by_addr.get(val) or containing_func(func_ranges, val)
                if fn != "<unknown>":
                    note = f"  -> {fn}"
            print(f"  [{i:3d}] (+0x{i*4:03x}, 0x{base + eoff:08x}): 0x{val:08x}{note}")
    finally:
        f.close()


def cmd_data(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    elf_path = resolve_elf_path(ws, args.elf)
    f, _elf, _is_rel, endian, sec_bases, sec_data, sec_names, _sec_flags, sym_by_name, _sym_by_addr, _func_ranges, _relocs = load_elf_sections(elf_path)
    try:
        for tgt in args.targets:
            t_idx = None
            off = 0
            nbytes = args.bytes
            if tgt in sym_by_name:
                addr, sz, sh, sec_off, _st = sym_by_name[tgt]
                if not isinstance(sh, int) or sh not in sec_data:
                    print(f"// {tgt}: not in loadable section\n")
                    continue
                t_idx, off = sh, sec_off
                if nbytes == 0:
                    nbytes = min(max(sz, 16), 128)
                hdr = f"// {tgt} @ 0x{addr:08x} ({sec_names[t_idx]}+0x{off:x}, sym_size={sz}, showing {nbytes}B)"
            elif args.section:
                try:
                    off = int(tgt, 0)
                except ValueError:
                    print(f"// Symbol or offset not found: {tgt}\n")
                    continue
                for idx, sn in sec_names.items():
                    if sn == args.section and idx in sec_data:
                        t_idx = idx
                        break
                if t_idx is None:
                    print(f"// Section {args.section} not found\n")
                    continue
                nbytes = nbytes or 32
                hdr = f"// {args.section}+0x{off:x} (showing {nbytes}B)"
            else:
                try:
                    addr = int(tgt, 0)
                except ValueError:
                    print(f"// Symbol or address not found in {elf_path.name}: {tgt}\n")
                    continue
                for idx, data in sec_data.items():
                    b = sec_bases[idx]
                    if b <= addr < b + len(data):
                        t_idx = idx
                        off = addr - b
                        break
                if t_idx is None:
                    print(f"// Address 0x{addr:08x} not found in any section\n")
                    continue
                nbytes = nbytes or 32
                hdr = f"// 0x{addr:08x} ({sec_names[t_idx]}+0x{off:x}, showing {nbytes}B)"

            if off < 0 or off >= len(sec_data[t_idx]):
                print(f"{hdr}\n  (offset out of section bounds)\n")
                continue
            raw = sec_data[t_idx][off : off + nbytes]
            print(hdr)
            for i in range(0, len(raw), 16):
                chunk = raw[i : i + 16]
                hx = " ".join(f"{b:02x}" for b in chunk)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                print(f"  +0x{i:04x}: {hx:<47s}  |{asc}|")
            if len(raw) >= 4:
                words = [struct.unpack_from(f"{endian}I", raw, j)[0] for j in range(0, len(raw) - (len(raw) % 4), 4)]
                print("  u32: " + "  ".join(f"0x{w:08x}({w})" for w in words[:8]))
            print()
    finally:
        f.close()


def dwarf_enums_readelf(text: str, rx: re.Pattern[str] | None, values: set[int] | None, limit: int) -> list[str]:
    hits: list[str] = []
    cur_enum = "<anon>"
    in_enum = False
    cur_name = None
    cur_val = None

    def flush() -> None:
        nonlocal cur_name, cur_val
        if cur_name is None or cur_val is None:
            return
        matched = False
        if values is not None and cur_val in values:
            matched = True
        if rx is not None and rx.search(cur_name):
            matched = True
        if matched:
            hits.append(f"  {cur_enum} :: {cur_name} = {cur_val} (0x{cur_val:x})")
        cur_name = None
        cur_val = None

    for ln in text.splitlines():
        if "Abbrev Number:" in ln:
            flush()
            if "DW_TAG_enumeration_type" in ln:
                in_enum = True
                cur_enum = "<anon>"
            elif "DW_TAG_enumerator" in ln:
                pass
            elif ln.startswith(" <1>"):
                in_enum = False
        elif in_enum and cur_enum == "<anon>" and "DW_AT_name" in ln and cur_name is None:
            m = re.search(r":\s*([^:\s]+)\s*$", ln)
            if m:
                cur_enum = m.group(1)
        elif in_enum and "DW_AT_name" in ln:
            m = re.search(r":\s*([^:\s]+)\s*$", ln)
            if m:
                cur_name = m.group(1)
        elif in_enum and "DW_AT_const_value" in ln:
            m = re.search(r"DW_AT_const_value\s*:\s*(-?\d+)", ln)
            if m:
                cur_val = int(m.group(1))
        if len(hits) >= limit:
            break
    flush()
    return hits


def dwarf_via_pyelftools(elf_path: Path, rx: re.Pattern[str] | None, values: set[int] | None, limit: int) -> None:
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info():
            print("No DWARF debug_info present in this binary.")
            return
        di = elf.get_dwarf_info()
        target_tags = {"DW_TAG_structure_type", "DW_TAG_enumeration_type", "DW_TAG_union_type", "DW_TAG_typedef"}
        shown = 0
        enum_hits: list[str] = []
        for cu in di.iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag == "DW_TAG_enumeration_type":
                    ename_attr = die.attributes.get("DW_AT_name")
                    ename = ename_attr.value.decode("utf-8", "replace") if (ename_attr and isinstance(ename_attr.value, bytes)) else "<anon>"
                    for child in die.iter_children():
                        if child.tag != "DW_TAG_enumerator":
                            continue
                        cn = child.attributes.get("DW_AT_name")
                        cv = child.attributes.get("DW_AT_const_value")
                        cname = cn.value.decode("utf-8", "replace") if (cn and isinstance(cn.value, bytes)) else ""
                        cval = cv.value if cv else None
                        if cval is not None and ((values is not None and cval in values) or (rx is not None and rx.search(cname))):
                            enum_hits.append(f"  {ename} :: {cname} = {cval} (0x{cval:x})")
                if rx is None or die.tag not in target_tags:
                    continue
                name_attr = die.attributes.get("DW_AT_name")
                if not name_attr:
                    continue
                name = name_attr.value.decode("utf-8", "replace") if isinstance(name_attr.value, bytes) else str(name_attr.value)
                if not rx.search(name) or shown >= 5:
                    continue
                print(f"{die.tag} {name} (offset=0x{die.offset:x})")
                if die.tag == "DW_TAG_typedef" and "DW_AT_type" in die.attributes:
                    try:
                        ref_off = die.attributes["DW_AT_type"].value + cu.cu_offset
                        tdie = di.get_DIE_from_refaddr(ref_off)
                        if tdie:
                            die = tdie
                            print(f"  -> {die.tag} (byte_size={die.attributes.get('DW_AT_byte_size', '')})")
                    except Exception:
                        pass
                for child in die.iter_children():
                    cname_attr = child.attributes.get("DW_AT_name")
                    cname = cname_attr.value.decode("utf-8", "replace") if (cname_attr and isinstance(cname_attr.value, bytes)) else ""
                    if child.tag == "DW_TAG_member":
                        loc = child.attributes.get("DW_AT_data_member_location")
                        print(f"  +{loc.value if loc else '?'}: {cname}")
                    elif child.tag == "DW_TAG_enumerator":
                        val = child.attributes.get("DW_AT_const_value")
                        print(f"  {cname} = {val.value if val else '?'}")
                print()
                shown += 1
        if enum_hits:
            print(f"Matching enumerators ({len(enum_hits)}):")
            for h in enum_hits[:limit]:
                print(h)
        elif shown == 0:
            print("No DWARF type or enumerator matched.")


def cmd_dwarf(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    elf_path = resolve_elf_path(ws, args.elf)
    rx = re.compile(args.pattern, re.IGNORECASE) if args.pattern else None
    values = {int(v.strip(), 0) for v in args.values.split(",") if v.strip()} if args.values else None
    if rx is None and values is None:
        print("Error: specify a pattern regex and/or --values.", file=sys.stderr)
        sys.exit(1)

    readelf = find_readelf()
    if not readelf:
        dwarf_via_pyelftools(elf_path, rx, values, args.limit)
        return

    res = subprocess.run([readelf, "-wi", str(elf_path)], capture_output=True, text=True, errors="replace")
    if res.returncode != 0 or not res.stdout.strip():
        print("No DWARF debug_info present in this binary.")
        return

    shown_types = 0
    if rx is not None:
        lines = res.stdout.splitlines()
        blocks: list[list[str]] = []
        cur: list[str] = []
        for ln in lines:
            if ln.startswith(" <") and "Abbrev Number:" in ln:
                level = ln.split(">")[0].lstrip(" <")
                if level == "1":
                    if cur:
                        blocks.append(cur)
                    cur = [ln]
                    continue
            if cur:
                cur.append(ln)
        if cur:
            blocks.append(cur)

        by_id: dict[str, list[str]] = {}
        for blk in blocks:
            m = re.match(r" <\d+><([0-9a-fA-F]+)>:", blk[0])
            if m:
                by_id[m.group(1).lower()] = blk

        printed_ids: set[str] = set()
        for blk in blocks:
            if not any(tag in blk[0] for tag in ("DW_TAG_structure_type", "DW_TAG_enumeration_type", "DW_TAG_union_type", "DW_TAG_typedef")):
                continue
            if any(rx.search(l) for l in blk[:6]):
                print("\n".join(blk[:80]))
                if len(blk) > 80:
                    print(f"  ... ({len(blk) - 80} more lines truncated)")
                print()
                if "DW_TAG_typedef" in blk[0]:
                    for l in blk[:8]:
                        tm = re.search(r"DW_AT_type\s*:\s*<0x([0-9a-fA-F]+)>", l)
                        if tm and tm.group(1).lower() in by_id and tm.group(1).lower() not in printed_ids:
                            tid = tm.group(1).lower()
                            printed_ids.add(tid)
                            tblk = by_id[tid]
                            print("\n".join(tblk[:120]))
                            if len(tblk) > 120:
                                print(f"  ... ({len(tblk) - 120} more lines truncated)")
                            print()
                shown_types += 1
                if shown_types >= min(args.limit, 5):
                    break

    # Also match individual enumerators by name or integer value!
    if values is not None or (rx is not None and shown_types == 0):
        ehits = dwarf_enums_readelf(res.stdout, rx if shown_types == 0 else None, values, args.limit)
        if ehits:
            print(f"Matching enumerators ({len(ehits)}):")
            for h in ehits:
                print(h)
        elif shown_types == 0:
            print("No DWARF type or enumerator matched.")


def summarize_calls(text: str) -> str:
    lines = text.splitlines()
    out = []
    hist: list[str] = []
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        if s.startswith("Disassembly of section") or re.match(r"^[0-9a-fA-F]+ <[^>]+>:$", s) or s.startswith("; "):
            out.append(ln)
            hist.clear()
            continue
        is_reloc = bool(re.search(r"\bR_[A-Z0-9_]+\b", s))
        is_call = bool(re.search(r"\b(jal|jalr|jr\s+\$?t|jr\s+\$?v|jr\s+\$?a|bl|blx|blr|call)\b", s))
        if is_call:
            for prev in hist[-2:]:
                if prev not in out[-2:]:
                    out.append(prev)
            out.append(ln)
            hist.clear()
        elif is_reloc and not re.search(r"R_MIPS_(HI16|LO16)\s+\.rodata$", s):
            out.append(ln)
        elif re.match(r"^(?:0x)?[0-9a-fA-F]+:\s+", s):
            hist.append(ln)
            if len(hist) > 4:
                hist.pop(0)
    return "\n".join(out)


def _capstone_arch_mode(elf: ELFFile):
    import capstone as cs

    mach = elf.header["e_machine"]
    le = elf.little_endian
    bits = elf.elfclass
    if mach == "EM_MIPS":
        mode = (cs.CS_MODE_MIPS64 if bits == 64 else cs.CS_MODE_MIPS32) | (
            cs.CS_MODE_LITTLE_ENDIAN if le else cs.CS_MODE_BIG_ENDIAN
        )
        return cs.CS_ARCH_MIPS, mode
    if mach == "EM_ARM":
        mode = cs.CS_MODE_ARM | (cs.CS_MODE_LITTLE_ENDIAN if le else cs.CS_MODE_BIG_ENDIAN)
        return cs.CS_ARCH_ARM, mode
    if mach == "EM_AARCH64":
        return cs.CS_ARCH_ARM64, (cs.CS_MODE_LITTLE_ENDIAN if le else cs.CS_MODE_BIG_ENDIAN)
    if mach == "EM_X86_64":
        return cs.CS_ARCH_X86, cs.CS_MODE_64
    if mach == "EM_386":
        return cs.CS_ARCH_X86, cs.CS_MODE_32
    raise ValueError(f"Unsupported ELF architecture for Capstone disassembly: {mach}")


def disasm_with_capstone(elf_path: Path, targets: list[str], size: int, calls_only: bool = False) -> None:
    from capstone import Cs

    f, elf, _is_rel, _endian, sec_bases, sec_data, sec_names, _sec_flags, sym_by_name, sym_by_addr, _func_ranges, relocs = load_elf_sections(elf_path)
    try:
        arch, mode = _capstone_arch_mode(elf)
        is_mips = elf.header["e_machine"] == "EM_MIPS"
        md = Cs(arch, mode)
        for tgt in targets:
            lines_out = []
            if tgt in sym_by_name:
                addr, sz, sh, sec_off, _st = sym_by_name[tgt]
                if not isinstance(sh, int) or sh not in sec_data:
                    print(f"// {tgt}: not in loadable section\n")
                    continue
                t_idx, off = sh, sec_off
                length = size or (sz if sz > 0 else 256)
                lines_out.append(f"; {tgt} @ 0x{addr:08x} ({sec_names[t_idx]}+0x{off:x}, size={length})")
            else:
                try:
                    addr = int(tgt, 0)
                except ValueError:
                    print(f"// Function not found in {elf_path.name}: {tgt}\n")
                    continue
                t_idx = None
                off = 0
                for idx, data in sec_data.items():
                    b = sec_bases[idx]
                    if b <= addr < b + len(data):
                        t_idx = idx
                        off = addr - b
                        break
                if t_idx is None:
                    print(f"// Address 0x{addr:08x} not found in {elf_path.name}\n")
                    continue
                length = size or 256
                lines_out.append(f"; 0x{addr:08x} (size={length})")

            code = sec_data[t_idx][off : off + length]
            for ins in md.disasm(code, addr):
                ins_off = off + (ins.address - addr)
                note = []
                if (t_idx, ins_off) in relocs:
                    rt, sn, sh, sv = relocs[(t_idx, ins_off)]
                    note.append(f"RELOC:{sn}")
                    if is_mips and rt == 6 and isinstance(sh, int) and sh in sec_data and sn.startswith(".rodata"):
                        try:
                            imm = int(ins.op_str.split(",")[-1].strip(), 0)
                            if imm < 0:
                                imm += 0x10000
                            d = sec_data[sh]
                            s_off = sv + imm
                            end = d.find(b"\x00", s_off, s_off + 80)
                            raw = d[s_off:end] if end != -1 else d[s_off : s_off + 80]
                            if raw and all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
                                note.append(f"str={raw.decode('ascii', 'replace')!r}")
                        except ValueError:
                            pass
                elif ins.mnemonic in ("jal", "j", "bl", "blx", "call"):
                    try:
                        t_addr = int(ins.op_str.strip(), 0)
                        if t_addr in sym_by_addr:
                            note.append(f"-> {sym_by_addr[t_addr]}")
                    except ValueError:
                        pass
                c = f"  ; {' | '.join(note)}" if note else ""
                lines_out.append(f"  0x{ins.address:08x}:  {ins.mnemonic:8s} {ins.op_str}{c}")
            txt = "\n".join(lines_out)
            print(summarize_calls(txt) if calls_only else txt)
            print()
    finally:
        f.close()


def cmd_disasm(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    elf_path = resolve_elf_path(ws, args.elf)
    machine = "EM_MIPS"
    little_endian = False
    try:
        with elf_path.open("rb") as ef:
            hdr = ELFFile(ef)
            machine = hdr.header["e_machine"]
            little_endian = hdr.little_endian
    except Exception:
        pass
    objdump = find_objdump(machine, little_endian)
    if objdump and not args.capstone:
        for tgt in args.targets:
            cmd = [objdump, "-dr"]
            if args.lines:
                cmd.append("-l")
            if tgt.startswith("0x") or tgt.startswith("0X"):
                start = int(tgt, 0)
                stop = start + (args.size or 256)
                cmd += [f"--start-address={start:#x}", f"--stop-address={stop:#x}"]
            else:
                cmd += [f"--disassemble={tgt}"]
            cmd.append(str(elf_path))
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
            body = res.stdout.rstrip()
            # objdump prints just header when --disassemble=<missing> matches nothing
            if body and ("<"+tgt+">:" in body or tgt.startswith("0x") or tgt.startswith("0X") or re.search(r"^\s+[0-9a-f]+:\s+[0-9a-f]{2,8}", body, re.M)):
                print(summarize_calls(body) if args.calls else body)
                print()
            else:
                disasm_with_capstone(elf_path, [tgt], args.size, calls_only=args.calls)
        return
    disasm_with_capstone(elf_path, args.targets, args.size, calls_only=args.calls)


def main() -> None:
    ap = argparse.ArgumentParser(description="Unified fast query helper for Realtek / embedded Linux firmware workspaces")
    ap.add_argument("--workspace", default=".", help="Firmware workspace root (default: .)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_s = sub.add_parser("search", help="Regex search across decompiled/ and/or indexes/")
    p_s.add_argument("regex")
    p_s.add_argument("--programs", nargs="*")
    p_s.add_argument("--limit", type=int, default=40, help="Per-file hit limit")
    p_s.add_argument("--max-total", type=int, default=120, help="Total printed hit limit")

    p_dec = sub.add_parser("decompile", help="Batch-fetch decompiled C for one or more functions")
    p_dec.add_argument("program")
    p_dec.add_argument("targets", nargs="+")

    p_xr = sub.add_parser("xrefs", help="Query incoming/outgoing xrefs (Ghidra TSV or fast ELF scan)")
    p_xr.add_argument("program")
    p_xr.add_argument("target")
    p_xr.add_argument("--direction", choices=("to", "from", "both"), default="both")
    p_xr.add_argument("--limit", type=int, default=80)

    p_tb = sub.add_parser("table", help="Decode 32-bit pointer/jump tables in ET_EXEC or .ko ELFs")
    p_tb.add_argument("elf")
    p_tb.add_argument("target", help="Symbol name, VA (0x...), or section-relative offset with --section")
    p_tb.add_argument("--section", help="Section name when passing relative offset (e.g. .rodata)")
    p_tb.add_argument("--indices", help="Comma-separated indices or ranges, e.g. 50,51,52 or 0-15")
    p_tb.add_argument("--count", type=int, default=16, help="Number of entries when --indices is omitted")

    p_d = sub.add_parser("data", help="Dump ELF symbol/address bytes + u32 + ASCII")
    p_d.add_argument("elf")
    p_d.add_argument("targets", nargs="+")
    p_d.add_argument("--bytes", type=int, default=0)
    p_d.add_argument("--section", help="Section name when passing relative offset (e.g. .data)")

    p_dw = sub.add_parser("dwarf", help="Extract DWARF struct/enum/typedef or match enumerator names/values")
    p_dw.add_argument("elf")
    p_dw.add_argument("pattern", nargs="?", default=None, help="Regex for type or enumerator name")
    p_dw.add_argument("--values", help="Comma-separated integer enum values to reverse-lookup (e.g. 192,193,1274)")
    p_dw.add_argument("--limit", type=int, default=60)

    p_dis = sub.add_parser("disasm", help="Batch-disassemble functions/ranges with relocs (arch-aware)")
    p_dis.add_argument("elf")
    p_dis.add_argument("targets", nargs="+")
    p_dis.add_argument("--size", type=int, default=0)
    p_dis.add_argument("--lines", action="store_true", help="Include DWARF source line annotations")
    p_dis.add_argument("--calls", action="store_true", help="Compact summary: call sites, relocs, and jump-table refs only")
    p_dis.add_argument("--capstone", action="store_true", help="Force pure-Python capstone backend")

    args = ap.parse_args()
    {
        "search": cmd_search,
        "decompile": cmd_decompile,
        "xrefs": cmd_xrefs,
        "table": cmd_table,
        "data": cmd_data,
        "dwarf": cmd_dwarf,
        "disasm": cmd_disasm,
    }[args.cmd](args)


if __name__ == "__main__":
    main()
