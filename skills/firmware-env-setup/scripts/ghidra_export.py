#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "pyghidra",
# ]
# ///
"""
One-time exporter: dumps every program in an analyzed Ghidra project to
searchable chunked decompiled C + index.tsv + symbols.tsv + strings.tsv + xrefs.tsv.
Zero JVM startup required for subsequent queries via fw_query.py.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import re
import shutil
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", category=DeprecationWarning)


def configure_ghidra_env() -> None:
    cache = Path(
        os.environ.get("RTK_RE_TOOLS_DIR")
        or os.environ.get("RTL930X_RE_TOOLS_DIR")
        or (Path.home() / ".local" / "opt" / "fw-re")
    )
    if "GHIDRA_INSTALL_DIR" not in os.environ:
        cand = cache / "ghidra"
        if cand.is_dir():
            os.environ["GHIDRA_INSTALL_DIR"] = str(cand)
    if "JAVA_HOME" not in os.environ:
        for jdk in (cache / "jdk25", cache / "jdk"):
            if (jdk / "bin" / "java").is_file():
                os.environ["JAVA_HOME"] = str(jdk)
                break
        else:
            sys_java = shutil.which("java")
            if sys_java:
                os.environ["JAVA_HOME"] = str(Path(sys_java).resolve().parent.parent)


def sanitize_c_str(s: str) -> str:
    return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def export_program(proj_dir: Path, proj_name: str, prog_name: str, out_dir: Path, funcs_per_chunk: int = 80) -> None:
    import pyghidra
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor

    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", prog_name)
    dest = out_dir / safe_name
    dest.mkdir(parents=True, exist_ok=True)
    c_dir = dest / "src"
    c_dir.mkdir(exist_ok=True)

    t0 = time.time()
    monitor = ConsoleTaskMonitor()

    with pyghidra.open_program(
        None,
        project_location=str(proj_dir),
        project_name=proj_name,
        program_name=prog_name,
        analyze=False,
        nested_project_location=False,
    ) as flat_api:
        program = flat_api.getCurrentProgram()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()

        sym_lines = ["addr\tsize\tkind\tname\tsignature"]
        for fn in fm.getFunctions(True):
            sym_lines.append(
                f"0x{fn.getEntryPoint()}\t{fn.getBody().getNumAddresses()}\tFUNC\t{fn.getName()}\t{fn.getSignature()}"
            )
        for sym in program.getSymbolTable().getAllSymbols(True):
            if fm.getFunctionAt(sym.getAddress()) is not None:
                continue
            name = sym.getName()
            if name.startswith("LAB_") or name.startswith("DAT_") or name.startswith("caseD_"):
                continue
            sym_lines.append(f"0x{sym.getAddress()}\t0\t{sym.getSymbolType()}\t{name}\t")
        (dest / "symbols.tsv").write_text("\n".join(sym_lines) + "\n")

        str_lines = ["addr\tstring\treferencing_funcs"]
        for data in program.getListing().getDefinedData(True):
            if not data.hasStringValue():
                continue
            val = sanitize_c_str(str(data.getValue() or ""))
            if not val:
                continue
            refs = []
            for r in rm.getReferencesTo(data.getAddress()):
                fn = fm.getFunctionContaining(r.getFromAddress())
                refs.append(f"{fn.getName()}@0x{r.getFromAddress()}" if fn else f"0x{r.getFromAddress()}")
            str_lines.append(f"0x{data.getAddress()}\t{val}\t{','.join(refs[:16])}")
        (dest / "strings.tsv").write_text("\n".join(str_lines) + "\n")

        xref_lines = ["from_addr\tfrom_func\tto_addr\tto_name\tref_type"]
        sym_table = program.getSymbolTable()
        for fn in fm.getFunctions(True):
            fn_name = fn.getName()
            for r_from in rm.getReferenceSourceIterator(fn.getBody(), True):
                for r in rm.getReferencesFrom(r_from):
                    to_addr = r.getToAddress()
                    to_fn = fm.getFunctionAt(to_addr)
                    if to_fn is not None:
                        to_name = to_fn.getName()
                    else:
                        p_sym = sym_table.getPrimarySymbol(to_addr)
                        to_name = p_sym.getName() if p_sym is not None else ""
                    if to_name or str(r.getReferenceType()).endswith("CALL"):
                        xref_lines.append(
                            f"0x{r_from}\t{fn_name}\t0x{to_addr}\t{to_name}\t{r.getReferenceType()}"
                        )
        (dest / "xrefs.tsv").write_text("\n".join(xref_lines) + "\n")

        decomp = DecompInterface()
        decomp.openProgram(program)
        index_lines = ["name\taddr\tsize\tfile\tstart_line\tend_line\tcalls"]
        chunk_idx = 0
        chunk_buf: list[str] = []
        chunk_line = 1
        chunk_count = 0
        n_ok = 0
        n_fail = 0

        def flush_chunk() -> None:
            nonlocal chunk_idx, chunk_buf, chunk_line, chunk_count
            if not chunk_buf:
                return
            fname = f"src/chunk_{chunk_idx:03d}.c"
            (dest / fname).write_text("".join(chunk_buf))
            chunk_idx += 1
            chunk_buf = []
            chunk_line = 1
            chunk_count = 0

        try:
            for fn in fm.getFunctions(True):
                if fn.isThunk():
                    continue
                res = decomp.decompileFunction(fn, 30, monitor)
                if res.decompileCompleted():
                    c_code = res.getDecompiledFunction().getC()
                    n_ok += 1
                else:
                    c_code = f"\n/* DECOMP FAILED: {res.getErrorMessage()} */\n"
                    n_fail += 1
                callees = sorted({cf.getName() for cf in fn.getCalledFunctions(monitor)})
                header = f"// === {fn.getName()} @ 0x{fn.getEntryPoint()} (size={fn.getBody().getNumAddresses()}) ===\n"
                block = header + c_code.rstrip() + "\n\n"
                n_lines = block.count("\n")
                fname = f"src/chunk_{chunk_idx:03d}.c"
                start_l = chunk_line
                end_l = chunk_line + n_lines - 1
                index_lines.append(
                    f"{fn.getName()}\t0x{fn.getEntryPoint()}\t{fn.getBody().getNumAddresses()}\t{fname}\t{start_l}\t{end_l}\t{','.join(callees[:20])}"
                )
                chunk_buf.append(block)
                chunk_line += n_lines
                chunk_count += 1
                if chunk_count >= funcs_per_chunk:
                    flush_chunk()
            flush_chunk()
        finally:
            decomp.dispose()

        (dest / "index.tsv").write_text("\n".join(index_lines) + "\n")
    dt = time.time() - t0
    print(f"[+] Exported {prog_name}: {n_ok} ok, {n_fail} fail, {chunk_idx} chunks in {dt:.1f}s -> {dest}")


def main() -> None:
    configure_ghidra_env()
    import pyghidra

    ap = argparse.ArgumentParser()
    ap.add_argument("--project-dir", required=True, type=Path)
    ap.add_argument("--project-name", default="fw")
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--programs", nargs="*", help="Specific program names (default: all)")
    args = ap.parse_args()

    # Suppress noisy JPype property-customization tracebacks emitted on JDK 25+
    with contextlib.redirect_stderr(io.StringIO()):
        pyghidra.start(verbose=False)

    proj_dir = args.project_dir.resolve()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    if args.programs:
        names = args.programs
    else:
        with pyghidra.open_project(str(proj_dir), args.project_name) as proj:
            names = [f.getName() for f in proj.getProjectData().getRootFolder().getFiles()]

    for name in sorted(names):
        export_program(proj_dir, args.project_name, name, args.out_dir.resolve())


if __name__ == "__main__":
    main()
