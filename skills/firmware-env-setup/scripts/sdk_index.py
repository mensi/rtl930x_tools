#!/usr/bin/env python3
"""
Pure-Python SQLite indexer for Realtek SDK (rtk-sdk from dms-1250-oss-release).
Indexes all chip families present in src/hal/chipdef/ (maple/RTL838x,
cypress/RTL839x, longan/RTL930x, mango/RTL931x):
  - Registers + MMIO offsets + exact bitfields [msb:lsb]
  - Header #define macros & enum constants (per chip family & common)
  - C function definitions (with file, start_line, end_line, chip scope)
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import time
from pathlib import Path

SCHEMA_VERSION = "2"

CHIP_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("maple", ("maple", "8380", "8381", "8382", "838x", "8330", "8332")),
    ("cypress", ("cypress", "8390", "8391", "8392", "8393", "8396", "839x", "8351", "8352", "8353")),
    ("longan", ("longan", "9300", "9301", "9302", "9303", "930x")),
    ("mango", ("mango", "9310", "9311", "9312", "9313", "931x")),
)
ACTIVE_SCOPES = ("maple", "cypress", "longan", "mango", "common")
OTHER_CHIPS = ("tiger", "barton")


def chip_scope(rel_path: str) -> str:
    low = rel_path.lower()
    for chip, tokens in CHIP_PATTERNS:
        for tok in tokens:
            if (
                f"/{tok}/" in low
                or f"_{tok}_" in low
                or f"_{tok}." in low
                or f"/{tok}." in low
                or f"dal_{tok}" in low
                or f"rtk_{tok}" in low
                or f"rtl{tok}" in low
            ):
                return chip
    for c in OTHER_CHIPS:
        if f"/{c}/" in low or f"_{c}_" in low or f"/{c}." in low or f"dal_{c}" in low or f"rtk_{c}" in low:
            return "other"
    return "common"


def parse_reg_fields(fp: Path) -> dict[str, list[tuple[str, str, int, int]]]:
    """Return fields_sym -> [(enum_name, field_name, lsp, len), ...]."""
    out: dict[str, list[tuple[str, str, int, int]]] = {}
    if not fp.is_file():
        return out
    text = fp.read_text(errors="replace")
    cur_sym = None
    cur_list: list[tuple[str, str, int, int]] = []
    cur_enum = cur_fname = None
    cur_lsp = cur_len = None

    def flush_field() -> None:
        nonlocal cur_enum, cur_fname, cur_lsp, cur_len
        if cur_sym and cur_enum and cur_lsp is not None and cur_len is not None:
            cur_list.append((cur_enum, cur_fname or cur_enum, cur_lsp, cur_len))
        cur_enum = cur_fname = None
        cur_lsp = cur_len = None

    for ln in text.splitlines():
        m_arr = re.match(r"rtk_regField_t\s+([A-Za-z0-9_]+)\s*\[\s*\]", ln)
        if m_arr:
            flush_field()
            if cur_sym:
                out[cur_sym] = cur_list
            cur_sym = m_arr.group(1)
            cur_list = []
            continue
        if not cur_sym:
            continue
        if ln.startswith("};"):
            flush_field()
            out[cur_sym] = cur_list
            cur_sym = None
            cur_list = []
            continue
        m = re.search(r"/\*\s*name\s*\*/\s*([A-Za-z0-9_]+)", ln)
        if m:
            flush_field()
            cur_enum = m.group(1)
            continue
        m = re.search(r"/\*\s*lsp\s*\*/\s*(\d+)", ln)
        if m:
            cur_lsp = int(m.group(1))
            continue
        m = re.search(r"/\*\s*len\s*\*/\s*(\d+)", ln)
        if m:
            cur_len = int(m.group(1))
            continue
        m = re.search(r'/\*\s*field name\s*\*/\s*"([^"]+)"', ln)
        if m:
            cur_fname = m.group(1)
    if cur_sym:
        flush_field()
        out[cur_sym] = cur_list
    return out


def parse_reg_list(fp: Path) -> list[dict]:
    regs: list[dict] = []
    if not fp.is_file():
        return regs
    lines = fp.read_text(errors="replace").splitlines()
    cur: dict | None = None
    for idx, ln in enumerate(lines, 1):
        m = re.search(r'/\*\s*register name\s*\*/\s*"([^"]+)"', ln)
        if m:
            if cur and "offset" in cur:
                regs.append(cur)
            cur = {"name": m.group(1), "line": idx, "port_lo": 0, "port_hi": 0, "arr_lo": 0, "arr_hi": 0, "bit_off": 0, "fields_sym": ""}
            continue
        if cur is None:
            continue
        m = re.search(r"/\*\s*offset address\s*\*/\s*(0x[0-9a-fA-F]+|\d+)", ln)
        if m:
            cur["offset"] = int(m.group(1), 0)
            continue
        m = re.search(r"/\*\s*port index\s*\*/\s*(\d+)\s*,\s*(\d+)", ln)
        if m:
            cur["port_lo"], cur["port_hi"] = int(m.group(1)), int(m.group(2))
            continue
        m = re.search(r"/\*\s*array index\s*\*/\s*(\d+)\s*,\s*(\d+)", ln)
        if m:
            cur["arr_lo"], cur["arr_hi"] = int(m.group(1)), int(m.group(2))
            continue
        m = re.search(r"/\*\s*bit offset\s*\*/\s*(\d+)", ln)
        if m:
            cur["bit_off"] = int(m.group(1))
            continue
        m = re.search(r"/\*\s*register fields\s*\*/\s*([A-Za-z0-9_]+)", ln)
        if m:
            cur["fields_sym"] = m.group(1)
            regs.append(cur)
            cur = None
    if cur and "offset" in cur:
        regs.append(cur)
    return regs


def parse_reg_enum_ids(fp: Path) -> dict[str, int]:
    """Best-effort map of LONGAN_<NAME>r -> sequential enum order (matches un-guarded order if needed)."""
    ids: dict[str, int] = {}
    if not fp.is_file():
        return ids
    idx = 0
    in_enum = False
    for ln in fp.read_text(errors="replace").splitlines():
        if "enum rtk_longan_reg_list_e" in ln or "typedef enum" in ln and not in_enum:
            in_enum = True
        if in_enum:
            m = re.match(r"\s*(LONGAN_[A-Za-z0-9_]+r)\s*,", ln)
            if m:
                ids[m.group(1)] = idx
                idx += 1
            elif "}" in ln and "rtk_longan_reg_list_e" in ln:
                break
    return ids


def index_sdk(sdk_root: Path, db_path: Path) -> None:
    t0 = time.time()
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE meta (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE regs (
            id INTEGER PRIMARY KEY,
            chip TEXT,
            name TEXT,
            offset INTEGER,
            port_lo INTEGER,
            port_hi INTEGER,
            arr_lo INTEGER,
            arr_hi INTEGER,
            bit_off INTEGER,
            fields_sym TEXT,
            rel_file TEXT,
            line_no INTEGER
        );
        CREATE TABLE reg_fields (
            reg_id INTEGER,
            enum_name TEXT,
            field_name TEXT,
            lsp INTEGER,
            len INTEGER
        );
        CREATE TABLE defines (
            name TEXT,
            value TEXT,
            scope TEXT,
            rel_file TEXT,
            line_no INTEGER
        );
        CREATE TABLE funcs (
            name TEXT,
            sig TEXT,
            scope TEXT,
            rel_file TEXT,
            start_line INTEGER,
            end_line INTEGER
        );
        CREATE INDEX idx_regs_chip ON regs(chip);
        CREATE INDEX idx_regs_name ON regs(name);
        CREATE INDEX idx_regs_off ON regs(offset);
        CREATE INDEX idx_rf_reg ON reg_fields(reg_id);
        CREATE INDEX idx_rf_name ON reg_fields(enum_name);
        CREATE INDEX idx_def_name ON defines(name);
        CREATE INDEX idx_defs_scope ON defines(scope);
        CREATE INDEX idx_func_name ON funcs(name);
        CREATE INDEX idx_funcs_scope ON funcs(scope);
    """)

    # 1. Dynamically discover and index all chipdef register & field lists
    chipdef_dir = sdk_root / "src/hal/chipdef"
    reg_files = sorted(chipdef_dir.glob("*/rtk_*_reg_list.c"))
    indexed_chips: list[str] = []
    chip_reg_counts: dict[str, int] = {}
    n_regs = 0
    n_fields = 0
    for reg_list_fp in reg_files:
        chip = reg_list_fp.parent.name.lower()
        reg_field_fp = reg_list_fp.parent / f"rtk_{chip}_regField_list.c"
        fields_map = parse_reg_fields(reg_field_fp)
        regs = parse_reg_list(reg_list_fp)
        if not regs:
            continue
        rel_reg_file = str(reg_list_fp.relative_to(sdk_root))
        indexed_chips.append(chip)
        chip_reg_counts[chip] = len(regs)
        n_regs += len(regs)
        for r in regs:
            cur.execute(
                "INSERT INTO regs(chip, name, offset, port_lo, port_hi, arr_lo, arr_hi, bit_off, fields_sym, rel_file, line_no) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (chip, r["name"], r["offset"], r["port_lo"], r["port_hi"], r["arr_lo"], r["arr_hi"], r["bit_off"], r["fields_sym"], rel_reg_file, r["line"]),
            )
            rid = cur.lastrowid
            f_rows = [
                (rid, enum_nm, fnm, lsp, flen)
                for enum_nm, fnm, lsp, flen in fields_map.get(r["fields_sym"], [])
            ]
            if f_rows:
                cur.executemany(
                    "INSERT INTO reg_fields(reg_id, enum_name, field_name, lsp, len) VALUES (?,?,?,?,?)",
                    f_rows,
                )
                n_fields += len(f_rows)

    cur.execute("INSERT INTO meta(key, value) VALUES (?, ?)", ("schema_version", SCHEMA_VERSION))
    cur.execute("INSERT INTO meta(key, value) VALUES (?, ?)", ("chips", ",".join(indexed_chips)))

    # 2. #define macros & enums across headers (all active chip families & common; skip giant generated lists)
    n_defs = 0
    def_rx = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$")
    enum_rx = re.compile(r"^\s*([A-Z][A-Z0-9_]{3,})\s*(?:=\s*([^,/\s}]+))?\s*,")
    for p in sorted(sdk_root.rglob("*.h")):
        rel = str(p.relative_to(sdk_root))
        sc = chip_scope(rel)
        if sc not in ACTIVE_SCOPES:
            continue
        if p.name.endswith("_regField_list.h") or p.name.endswith("_tableField_list.h"):
            continue
        if p.stat().st_size > 2_000_000:
            continue
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        rows = []
        in_enum = False
        for idx, ln in enumerate(text.splitlines(), 1):
            m = def_rx.match(ln)
            if m:
                val = m.group(2).strip()
                if len(val) <= 120:
                    rows.append((m.group(1), val, sc, rel, idx))
            elif "enum" in ln and ("typedef enum" in ln or re.match(r"^\s*enum\b", ln)):
                in_enum = True
            elif in_enum:
                if "}" in ln:
                    in_enum = False
                else:
                    em = enum_rx.match(ln)
                    if em:
                        rows.append((em.group(1), (em.group(2) or "<enum>").strip(), sc, rel, idx))
        if rows:
            cur.executemany("INSERT INTO defines(name, value, scope, rel_file, line_no) VALUES (?,?,?,?,?)", rows)
            n_defs += len(rows)

    # 3. C functions in all active chip families & common .c files
    n_funcs = 0
    for p in sorted(sdk_root.rglob("*.c")):
        rel = str(p.relative_to(sdk_root))
        sc = chip_scope(rel)
        if sc not in ACTIVE_SCOPES:
            continue
        if "reg_list" in p.name or "regField_list" in p.name or "table_list" in p.name or "tableField_list" in p.name:
            continue
        if p.stat().st_size > 1_500_000:
            continue
        try:
            lines = p.read_text(errors="replace").splitlines()
        except OSError:
            continue
        rows = []
        i = 0
        n_lines = len(lines)
        while i < n_lines:
            ln = lines[i]
            # Fast filter: Realtek SDK places '{' on column 0 on the line after function signature
            if ln == "{" and i > 0:
                sig_start = max(0, i - 4)
                sig_lines = []
                for j in range(i - 1, sig_start - 1, -1):
                    s = lines[j].strip()
                    if not s or s.startswith("/*") or s.startswith("*") or s.startswith("#") or s.endswith(";") or s.endswith("}"):
                        break
                    sig_lines.insert(0, s)
                sig = " ".join(sig_lines)
                m = re.match(r"^(?:[A-Za-z_][A-Za-z0-9_*\s]+?)\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*$", sig)
                if m and m.group(1) not in ("if", "for", "while", "switch", "return", "sizeof", "else"):
                    # Find closing '}' on column 0
                    end_l = i + 1
                    while end_l < n_lines and not lines[end_l].startswith("}"):
                        end_l += 1
                    rows.append((m.group(1), sig[:180], sc, rel, i, min(end_l + 1, n_lines)))
                    i = end_l + 1
                    continue
            i += 1
        if rows:
            cur.executemany("INSERT INTO funcs(name, sig, scope, rel_file, start_line, end_line) VALUES (?,?,?,?,?,?)", rows)
            n_funcs += len(rows)

    conn.commit()
    conn.close()
    dt = time.time() - t0
    sz_mb = db_path.stat().st_size / (1024 * 1024)
    per_chip = ", ".join(f"{c}={chip_reg_counts[c]}" for c in indexed_chips)
    print(f"[+] Indexed {n_regs} regs ({per_chip}), {n_fields} fields, {n_defs} #defines/enums, {n_funcs} funcs in {dt:.2f}s -> {db_path} ({sz_mb:.2f} MiB)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("sdk_root", type=Path)
    ap.add_argument("db_path", type=Path)
    args = ap.parse_args()
    index_sdk(args.sdk_root.resolve(), args.db_path.resolve())


if __name__ == "__main__":
    main()
