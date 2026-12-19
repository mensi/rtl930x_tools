#!/usr/bin/env python3
"""
Fast pure-Python multi-chip query CLI for the indexed Realtek reference SDK (ref_sdk_index.sqlite).
Supports maple (RTL838x), cypress (RTL839x), longan (RTL930x), mango (RTL931x), and all.
Zero external dependencies (stdlib sqlite3 + subprocess rg with pure-Python fallback).
"""

from __future__ import annotations

import argparse
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

CHIP_ALIASES = {
    "maple": "maple",
    "rtl8380": "maple",
    "rtl838x": "maple",
    "8380": "maple",
    "838x": "maple",
    "rtl8330": "maple",
    "cypress": "cypress",
    "rtl8390": "cypress",
    "rtl839x": "cypress",
    "8390": "cypress",
    "839x": "cypress",
    "rtl8350": "cypress",
    "longan": "longan",
    "rtl9300": "longan",
    "rtl930x": "longan",
    "9300": "longan",
    "930x": "longan",
    "mango": "mango",
    "rtl9310": "mango",
    "rtl931x": "mango",
    "9310": "mango",
    "931x": "mango",
    "all": "all",
}

CHIP_EXCLUDE_TOKENS: dict[str, tuple[str, ...]] = {
    "maple": ("maple", "8380", "8381", "8382", "8330", "8332"),
    "cypress": ("cypress", "8390", "8391", "8392", "8393", "8396", "8351", "8352", "8353"),
    "longan": ("longan", "9300", "9301", "9302", "9303"),
    "mango": ("mango", "9310", "9311", "9312", "9313"),
}
OTHER_CHIP_TOKENS = ("tiger", "barton")


def open_db(ws: Path) -> sqlite3.Connection:
    db = ws / "ref_sdk_index.sqlite"
    if not db.is_file():
        print(f"Error: {db} not found.", file=sys.stderr)
        sys.exit(1)
    return sqlite3.connect(str(db))


def normalize_chip(val: str | None, ws: Path) -> str:
    if val is None or val.strip().lower() == "auto":
        cf = ws / "extracted" / "chip_family.txt"
        if cf.is_file():
            raw = cf.read_text(errors="replace").strip().lower()
            if raw in CHIP_ALIASES and CHIP_ALIASES[raw] != "all":
                return CHIP_ALIASES[raw]
        return "all"
    key = val.strip().lower()
    if key in CHIP_ALIASES:
        return CHIP_ALIASES[key]
    print(f"Error: unknown --chip {val!r}. Valid: auto, maple/rtl838x, cypress/rtl839x, longan/rtl930x, mango/rtl931x, all", file=sys.stderr)
    sys.exit(2)


def active_chip(args: argparse.Namespace, ws: Path) -> str:
    raw = args.sub_chip if getattr(args, "sub_chip", None) is not None else args.chip
    return normalize_chip(raw, ws)


def exclude_tokens_for(chip: str) -> tuple[str, ...]:
    if chip == "all":
        return ()
    tokens: list[str] = list(OTHER_CHIP_TOKENS)
    for fam, toks in CHIP_EXCLUDE_TOKENS.items():
        if fam != chip:
            tokens.extend(toks)
    return tuple(tokens)


def cmd_chips(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    chip = active_chip(args, ws)
    conn = open_db(ws)
    cur = conn.cursor()
    cf = ws / "extracted" / "chip_family.txt"
    detected = cf.read_text(errors="replace").strip() if cf.is_file() else "(none)"
    print(f"Workspace auto-detected chip_family: {detected}")
    print(f"Active chip filter: {chip}")
    try:
        meta = dict(cur.execute("SELECT key, value FROM meta").fetchall())
        print(f"Index schema_version: {meta.get('schema_version', '1')}  chips: {meta.get('chips', 'longan')}")
    except sqlite3.OperationalError:
        print("Index schema_version: 1 (legacy Longan-only)")
    print("\nCounts:")
    reg_counts = dict(cur.execute("SELECT chip, COUNT(*) FROM regs GROUP BY chip ORDER BY chip").fetchall())
    def_counts = dict(cur.execute("SELECT scope, COUNT(*) FROM defines GROUP BY scope ORDER BY scope").fetchall())
    fn_counts = dict(cur.execute("SELECT scope, COUNT(*) FROM funcs GROUP BY scope ORDER BY scope").fetchall())
    scopes = sorted(set(reg_counts) | set(def_counts) | set(fn_counts))
    for sc in scopes:
        print(f"  {sc:8s}  regs={reg_counts.get(sc, 0):5d}  defines/enums={def_counts.get(sc, 0):6d}  funcs={fn_counts.get(sc, 0):5d}")
    conn.close()


def cmd_reg(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    chip = active_chip(args, ws)
    conn = open_db(ws)
    cur = conn.cursor()
    q = args.query
    # Numeric offset lookup if 0x...
    if re.match(r"^0x[0-9a-fA-F]+$", q):
        off = int(q, 16)
        if chip == "all":
            rows = cur.execute(
                "SELECT id, chip, name, offset, port_lo, port_hi, arr_lo, arr_hi, bit_off, rel_file, line_no FROM regs WHERE offset = ? ORDER BY chip, name LIMIT ?",
                (off, args.limit),
            ).fetchall()
        else:
            rows = cur.execute(
                "SELECT id, chip, name, offset, port_lo, port_hi, arr_lo, arr_hi, bit_off, rel_file, line_no FROM regs WHERE chip = ? AND offset = ? ORDER BY name LIMIT ?",
                (chip, off, args.limit),
            ).fetchall()
    else:
        like = f"%{q}%"
        if chip == "all":
            rows = cur.execute(
                """
                SELECT DISTINCT r.id, r.chip, r.name, r.offset, r.port_lo, r.port_hi, r.arr_lo, r.arr_hi, r.bit_off, r.rel_file, r.line_no
                FROM regs r LEFT JOIN reg_fields f ON f.reg_id = r.id
                WHERE r.name LIKE ? OR f.enum_name LIKE ? OR f.field_name LIKE ?
                ORDER BY r.chip, r.offset
                LIMIT ?
                """,
                (like, like, like, args.limit),
            ).fetchall()
        else:
            rows = cur.execute(
                """
                SELECT DISTINCT r.id, r.chip, r.name, r.offset, r.port_lo, r.port_hi, r.arr_lo, r.arr_hi, r.bit_off, r.rel_file, r.line_no
                FROM regs r LEFT JOIN reg_fields f ON f.reg_id = r.id
                WHERE r.chip = ? AND (r.name LIKE ? OR f.enum_name LIKE ? OR f.field_name LIKE ?)
                ORDER BY r.offset
                LIMIT ?
                """,
                (chip, like, like, like, args.limit),
            ).fetchall()

    if not rows:
        print(f"No registers matched {q!r} (chip={chip}).")
        conn.close()
        return
    for rid, rchip, name, off, plo, phi, alo, ahi, boff, rf, lno in rows:
        meta = []
        if phi or plo:
            meta.append(f"port={plo}..{phi}")
        if ahi or alo:
            meta.append(f"idx={alo}..{ahi}")
        if boff:
            meta.append(f"bit_off={boff}")
        if phi > plo or ahi > alo:
            if 0 < boff < 32:
                per_word = 32 // boff
                meta.append(f"{per_word}/word -> addr=0x{off:04x}+4*(idx//{per_word}), lsb={boff}*(idx%{per_word})")
            elif boff in (0, 32):
                meta.append(f"1/word -> addr=0x{off:04x}+4*idx")
        meta_s = f" [{', '.join(meta)}]" if meta else ""
        print(f"{rchip.upper()}_{name}r  offset=0x{off:04x}{meta_s}  ({rf}:{lno})")
        flds = cur.execute(
            "SELECT enum_name, field_name, lsp, len FROM reg_fields WHERE reg_id = ? ORDER BY lsp DESC",
            (rid,),
        ).fetchall()
        for en, fn, lsp, flen in flds:
            msb = lsp + flen - 1
            rng = f"[{msb}:{lsp}]" if flen > 1 else f"[{lsp}]"
            print(f"  {rng:8s}  {en}  (\"{fn}\")")
    conn.close()


def cmd_define(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    chip = active_chip(args, ws)
    conn = open_db(ws)
    cur = conn.cursor()
    like = f"%{args.query}%"
    if chip == "all":
        rows = cur.execute(
            "SELECT name, value, scope, rel_file, line_no FROM defines WHERE name LIKE ? OR value LIKE ? ORDER BY scope, name LIMIT ?",
            (like, like, args.limit),
        ).fetchall()
    else:
        rows = cur.execute(
            "SELECT name, value, scope, rel_file, line_no FROM defines WHERE scope IN (?, 'common') AND (name LIKE ? OR value LIKE ?) ORDER BY (scope = ?) DESC, name LIMIT ?",
            (chip, like, like, chip, args.limit),
        ).fetchall()
    if not rows:
        print(f"No #defines/enums matched {args.query!r} (chip={chip}).")
        conn.close()
        return
    for nm, val, sc, rf, lno in rows:
        print(f"[{sc:7s}] {nm} = {val}  ({rf}:{lno})")
    conn.close()


def cmd_func(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    chip = active_chip(args, ws)
    conn = open_db(ws)
    cur = conn.cursor()
    like = f"%{args.query}%"
    if chip == "all":
        rows = cur.execute(
            "SELECT name, sig, scope, rel_file, start_line, end_line FROM funcs WHERE name LIKE ? ORDER BY scope, name LIMIT ?",
            (like, args.limit),
        ).fetchall()
    else:
        rows = cur.execute(
            "SELECT name, sig, scope, rel_file, start_line, end_line FROM funcs WHERE scope IN (?, 'common') AND name LIKE ? ORDER BY (scope = ?) DESC, name LIMIT ?",
            (chip, like, chip, args.limit),
        ).fetchall()
    if not rows:
        print(f"No functions matched {args.query!r} (chip={chip}).")
        conn.close()
        return
    for nm, sig, sc, rf, sl, el in rows:
        print(f"[{sc:7s}] {nm}  ({rf}:{sl}-{el})")
        print(f"          {sig}")
    conn.close()


def cmd_show_func(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    chip = active_chip(args, ws)
    conn = open_db(ws)
    cur = conn.cursor()
    for target in args.names:
        if chip == "all":
            rows = cur.execute(
                "SELECT name, rel_file, start_line, end_line FROM funcs WHERE name = ? ORDER BY scope LIMIT 2",
                (target,),
            ).fetchall()
        else:
            rows = cur.execute(
                "SELECT name, rel_file, start_line, end_line FROM funcs WHERE name = ? AND scope IN (?, 'common') ORDER BY (scope = ?) DESC LIMIT 2",
                (target, chip, chip),
            ).fetchall()
        if not rows:
            print(f"// Function not found (chip={chip}): {target}\n")
            continue
        nm, rf, sl, el = rows[0]
        fp = ws / "ref_sdk" / rf
        if not fp.is_file():
            print(f"// Missing file: {fp}\n")
            continue
        lines = fp.read_text(errors="replace").splitlines()
        cap = min(el, sl + args.max_lines - 1)
        print(f"// === {nm} ({rf}:{sl}-{el}) ===")
        print("\n".join(lines[sl - 1 : cap]))
        if el > cap:
            print(f"// ... ({el - cap} more lines truncated)")
        print()
    conn.close()


def cmd_search(args: argparse.Namespace) -> None:
    ws = Path(args.workspace).resolve()
    chip = active_chip(args, ws)
    sdk = ws / "ref_sdk"
    excl = exclude_tokens_for(chip)
    lines: list[str] = []
    if shutil.which("rg"):
        cmd = ["rg", "-n", "-i", "--max-count", str(args.per_file)]
        for tok in excl:
            cmd.extend(["-g", f"!*{tok}*"])
        cmd.extend([args.regex, str(sdk)])
        res = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        lines = res.stdout.splitlines()
    else:
        rx = re.compile(args.regex, re.IGNORECASE)
        for p in sorted(sdk.rglob("*")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(sdk))
            rel_low = rel.lower()
            if excl and any(tok in rel_low for tok in excl):
                continue
            if p.suffix.lower() not in (".c", ".h", ".txt", ".cfg", ".mk", ".s"):
                continue
            hits = 0
            try:
                for lno, ln in enumerate(p.read_text(errors="replace").splitlines(), 1):
                    if rx.search(ln):
                        lines.append(f"ref_sdk/{rel}:{lno}:{ln}")
                        hits += 1
                        if hits >= args.per_file:
                            break
            except OSError:
                continue
            if len(lines) >= args.limit + 1:
                break
    for ln in lines[: args.limit]:
        print(ln.replace(str(sdk) + "/", "ref_sdk/"))
    if len(lines) > args.limit:
        print(f"... ({len(lines) - args.limit} more matches truncated)")
    if not lines:
        print("No matches found.")


def _add_chip_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--chip",
        dest="sub_chip",
        default=None,
        help="Chip filter: auto (default), maple/rtl838x, cypress/rtl839x, longan/rtl930x, mango/rtl931x, all",
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Fast multi-chip query helper for indexed Realtek reference SDK")
    ap.add_argument("--workspace", default=".")
    ap.add_argument(
        "--chip",
        default=None,
        help="Chip filter: auto (default), maple/rtl838x, cypress/rtl839x, longan/rtl930x, mango/rtl931x, all",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_c = sub.add_parser("chips", help="Show auto-detected chip family and per-chip index counts")
    _add_chip_arg(p_c)

    p_r = sub.add_parser("reg", help="Lookup register by name, field, or 0xOFFSET")
    p_r.add_argument("query")
    p_r.add_argument("--limit", type=int, default=20)
    _add_chip_arg(p_r)

    p_d = sub.add_parser("define", help="Search #define macros & enums (active chip + common)")
    p_d.add_argument("query")
    p_d.add_argument("--limit", type=int, default=40)
    _add_chip_arg(p_d)

    p_f = sub.add_parser("func", help="Search C function definitions (prioritizes active chip)")
    p_f.add_argument("query")
    p_f.add_argument("--limit", type=int, default=40)
    _add_chip_arg(p_f)

    p_sf = sub.add_parser("show-func", help="Print body of one or more SDK C functions")
    p_sf.add_argument("names", nargs="+")
    p_sf.add_argument("--max-lines", type=int, default=140)
    _add_chip_arg(p_sf)

    p_s = sub.add_parser("search", help="Chip-scoped search across ref_sdk/ (uses rg or pure-Python fallback)")
    p_s.add_argument("regex")
    p_s.add_argument("--per-file", type=int, default=8)
    p_s.add_argument("--limit", type=int, default=60)
    _add_chip_arg(p_s)

    args = ap.parse_args()
    {
        "chips": cmd_chips,
        "reg": cmd_reg,
        "define": cmd_define,
        "func": cmd_func,
        "show-func": cmd_show_func,
        "search": cmd_search,
    }[args.cmd](args)


if __name__ == "__main__":
    main()
