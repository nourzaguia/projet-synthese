#!/usr/bin/env python3
"""
verify_pov.py - VeriSec, verification of the PoV inputs with CBMC.

Each finding of runs/pov/<ID>_<A|B>.json is classified:
  RETIREE      the model states that no input triggers it;
  HORS PORTEE  not a memory-safety or signed-overflow claim (cannot be checked by CBMC);
  otherwise the input given by the model is written into the original program and CBMC
  is run (--unwind 120 --unwinding-assertions). Inputs not given are set to 0.
  PROUVEE      CBMC fails at the stated line (+/-1) and not in the control run (all inputs 0);
  NON PROUVEE  no failure at that line; DEFAUT: the control run already fails there;
  INCOMPLET    unwinding assertion failed; ERREUR: compilation error or timeout.

Output: runs/pov/pov_verification.csv, runs/pov/cbmc_logs/, runs/pov/harnesses/

Usage:
  python3 verify_pov.py dataset runs
"""

import argparse
import csv
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import verify_fixes as vf

CBMC_TIMEOUT = 300
UNWIND = "120"
LETTER = {"A": "vulnerable", "B": "patched"}

# Input variables of each case: (variable, function where it is declared).
# These are the variables the cleaned program reads before setting (the dataset's input).
# V09: curpath and namebuf are also read past their first byte by the dataset's strcat
# (it reads src[1] even when src is empty), so they are inputs too and are set to 0.
CASE_INPUTS = {
    "V05": [("input", "main"), ("anglelev", "main")],
    "V06": [("tag", "main")],
    "V09": [("pathname", "main"), ("result", "main"), ("chroot_path", "main"),
            ("workpath", "realpath"), ("curpath", "realpath"), ("namebuf", "realpath")],
    "V10": [("qp", "main"), ("sysloginfo", "main"), ("syslogdname", "main"),
            ("fname", "nslookup")],
    "V12": [("in", "main")],
    "V13": [("in", "main")],
}
# Declared-but-bodiless function that delivers the case's input stream ("values_read").
STREAM_FUNC = {"V06": "input_char", "V10": "input_int", "V13": "input_int"}

# Claims CBMC (--bounds-check --pointer-check [--signed-overflow-check]) can prove.
MEMORY_CWES = {"119", "120", "121", "122", "124", "125", "126", "127", "129", "131", "193",
               "787", "788", "805", "806", "190", "191", "128", "680", "562", "825", "416",
               "476", "823", "466"}
EFFECT_WORDS = re.compile(
    r"out[- ]of[- ]bounds|overflow|overrun|past the end|beyond|outside|wrap|dangling|"
    r"dead|freed|stack address|null pointer|over-?read|over-?write|writes? past|reads? past",
    re.I)
IGNORED_KEYS = re.compile(r"\b(after|beyond|past|stdin)\b", re.I)


# ---------------------------------------------------------------------------
def cwe_num(cwe):
    m = re.search(r"(\d+)", str(cwe or ""))
    return m.group(1) if m else ""


def in_scope(f):
    return cwe_num(f.get("cwe")) in MEMORY_CWES and bool(EFFECT_WORDS.search(
        f"{f.get('title', '')} {f.get('expected_effect', '')}"))


def pov_flags(mapping_flags):
    out, skip = [], False
    for x in mapping_flags:
        if skip:
            skip = False
            continue
        if x == "--unwind":
            skip = True
            continue
        if x == "--no-unwinding-assertions":
            continue
        out.append(x)
    return out + ["--unwind", UNWIND, "--unwinding-assertions"]


def spaced(s):
    return " " + re.sub(r"[^A-Za-z0-9]+", " ", s).strip() + " "


def resolve_key(key, case_vars, bodiless):
    """Map a model input name to ('var', lvalue, base) / ('func', name) / ('ignore', why)."""
    k = key.strip()
    m = re.match(r"(.+?)_(returns|return_values|return)$", k)
    if m and m.group(1) in bodiless:
        return ("func", m.group(1))
    if IGNORED_KEYS.search(spaced(k)):
        return ("ignore", f"'{key}': outside any object or not a program input")
    base = re.split(r"\.|->", k)[0]
    if base in case_vars and re.fullmatch(r"[A-Za-z_]\w*((\.|->)[A-Za-z_]\w*)*", k):
        return ("var", k, base)
    hits = [v for v in case_vars if spaced(v) in spaced(k)]
    if hits:
        v = max(hits, key=len)
        return ("var", v, v)
    return ("ignore", f"'{key}': no matching input variable")


def decl_end_line(lines, first, last, var):
    """Index of the line that ends the declaration statement of var in lines[first..last]."""
    types = r"\s*(const\s+|unsigned\s+|signed\s+|static\s+)*(char|int|short|long|Char|struct\s+\w+|[A-Za-z_]\w*_t)\b"
    for i in range(first, last + 1):
        if not re.search(rf"(^|[\s,*]){re.escape(var)}\s*(\[|;|,|=)", lines[i]):
            continue
        prev = next((lines[j] for j in range(i - 1, first - 1, -1) if lines[j].strip()), "")
        if re.match(types, lines[i]) or prev.rstrip().endswith(","):
            j = i
            while j <= last and ";" not in lines[j]:
                j += 1
            return j
    return None


def c_assign(lv, value, is_array):
    """C statements assigning value to lvalue lv (guarded, no loop)."""
    if isinstance(value, list):
        if not is_array:
            return f"{lv} = (__typeof__({lv}))({int(value[0])});" if value else ""
        return "".join(
            f"if ({k} < (int)(sizeof({lv})/sizeof({lv}[0]))) {lv}[{k}] = (__typeof__({lv}[0]))({int(v)}); "
            for k, v in enumerate(value))
    if isinstance(value, bool) or value is None:
        return ""
    if is_array:
        return f"{lv}[0] = (__typeof__({lv}[0]))({int(value)});"
    return f"{lv} = (__typeof__({lv}))({int(value)});"


def build_program(prog, case, finding, notes, bodiless):
    """program.c with the input written in (same line count) + {func: sequence}."""
    lines = prog.split("\n")
    funcs = {n: (prog.count("\n", 0, s), prog.count("\n", 0, e)) for n, s, e in vf.functions(prog)}
    case_vars = [v for v, _ in CASE_INPUTS[case]]
    where, is_arr = {}, {}
    for var, fn in CASE_INPUTS[case]:
        if fn not in funcs:
            raise SystemExit(f"{case}: function {fn} not found in program.c")
        i = decl_end_line(lines, funcs[fn][0], funcs[fn][1], var)
        if i is None:
            raise SystemExit(f"{case}: declaration of {var} not found in {fn}()")
        where[var] = i
        stmt = " ".join(lines[max(funcs[fn][0], i - 3):i + 1])
        is_arr[var] = bool(re.search(rf"\b{re.escape(var)}\s*\[", stmt))

    code = {i: [] for i in where.values()}
    for var in case_vars:                       # 1. everything to 0
        z = (f"__CPROVER_array_set({var}, 0);" if is_arr[var] else
             f"{{ static __typeof__({var}) pov_z_{var}; {var} = pov_z_{var}; }}")
        code[where[var]].append(z)

    seqs = {}
    if finding is not None:                     # 2. the model's values
        for key, value in (finding.get("inputs") or {}).items():
            r = resolve_key(key, case_vars, bodiless)
            if r[0] == "ignore":
                notes.append(r[1])
            elif r[0] == "func":
                seqs[r[1]] = value if isinstance(value, list) else [value]
            else:
                _, lv, base = r
                arr = is_arr[base] if lv == base else isinstance(value, list)
                s = c_assign(lv, value, arr)
                if s:
                    code[where[base]].append(s)
        sf = STREAM_FUNC.get(case)
        vr = finding.get("values_read") or []
        if sf and sf in bodiless and sf not in seqs and vr:
            seqs[sf] = vr
        elif vr and not sf:
            notes.append("values_read ignored (this case has no input function)")

    for i, stmts in code.items():
        lines[i] = lines[i] + "  " + " ".join(stmts)
    return "\n".join(lines), seqs


def stub_file(work, bodiless, protos, seqs):
    """pov_stubs.c: bodies for declared-but-bodiless functions (sequence, then 0)."""
    incs = sorted({inc for f in work.glob("program.c")
                   for inc in vf.includes(f.read_text(errors="replace")) if inc.startswith('"')})
    out = ["/* generated by verify_pov.py */"] + [f"#include {i}" for i in incs]
    for name in sorted(bodiless):
        ret, ptypes, var, knr = protos[name]
        params = ", ".join(f"{t} p{i}" for i, t in enumerate(ptypes))
        if var:
            params += ", ..."
        if not params:
            params = "" if knr else "void"
        seq = [int(x) for x in seqs.get(name, []) if isinstance(x, (int, float))]
        arr = ", ".join(map(str, seq)) or "0"
        out.append(f"static long pov_seq_{name}[] = {{{arr}}};\nstatic int pov_i_{name} = 0;")
        if ret == "void":
            body = f"if (pov_i_{name} < {len(seq)}) pov_i_{name}++;\n  return;"
        else:
            body = (f"if (pov_i_{name} < {len(seq)}) return ({ret})pov_seq_{name}[pov_i_{name}++];\n"
                    f"  return ({ret})0;")
        out.append(f"{ret} {name}({params})\n{{\n  {body}\n}}\n")
    (work / "pov_stubs.c").write_text("\n".join(out))


def bodiless_functions(work):
    c_files = sorted(work.glob("*.c"))
    h_files = sorted(work.glob("*.h"))
    text = "\n".join(f.read_text(errors="replace") for f in h_files + c_files)
    protos = vf.prototypes(text)
    defined = set()
    for f in c_files:
        defined |= {n for n, _, _ in vf.functions(f.read_text(errors="replace"))}
    skip = {"main", "malloc", "free", "calloc", "realloc"}
    return {n for n in protos if n not in defined and n not in skip and not n.startswith("__")}, protos


def run_cbmc(work, shim, flags, log):
    c_files = sorted(work.glob("*.c"))
    cmd = ["cbmc"] + [str(f) for f in c_files] + flags + ["-I", str(work), "-I", str(shim)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=CBMC_TIMEOUT)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        out = "TIMEOUT"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(" ".join(cmd) + "\n\n" + out)
    if out == "TIMEOUT":
        return "TIMEOUT", []
    fails = []
    for l in out.split("\n"):
        m = re.match(r"^\[([^\]]+)\]\s+(?:line\s+(\d+)\s+)?(.*?):\s+FAILURE\s*$", l.strip())
        if m:
            fails.append({"func": m.group(1).split(".")[0], "kind": m.group(1),
                          "line": int(m.group(2)) if m.group(2) else None, "desc": m.group(3)})
    if "VERIFICATION SUCCESSFUL" in out:
        return "SAFE", []
    if "VERIFICATION FAILED" in out:
        return "FAILED", fails
    return "COMPILE_ERROR", []


def matches(fails, line, prog_lines, program_funcs):
    """Failures attributable to the claimed line (±1)."""
    hit = []
    for f in fails:
        if "unwind" in f["kind"]:
            continue
        if f["func"] in program_funcs:
            if f["line"] is not None and abs(f["line"] - line) <= 1:
                hit.append(f)
        else:  # failure inside a library function: credited if that function is called on the line
            near = " ".join(prog_lines[max(0, line - 2):line + 1])
            if re.search(rf"\b{re.escape(f['func'])}\s*\(", near):
                hit.append(f)
    return hit


def prepared(src_dir, work, program_text, seqs):
    vf.prepare(src_dir, work, program_text)
    bodiless, protos = bodiless_functions(work)
    stub_file(work, bodiless, protos, seqs)
    return bodiless


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("runs")
    ap.add_argument("--only")
    args = ap.parse_args()
    if not shutil.which("cbmc"):
        raise SystemExit("cbmc not found (brew install cbmc)")

    dataset, runs = Path(args.dataset), Path(args.runs)
    pov = runs / "pov"
    mapping = {m["id"]: m for m in csv.DictReader(open(dataset / "mapping.csv"))}
    tmp = Path(tempfile.mkdtemp(prefix="pov_"))
    shim = tmp / "_shim"
    vf.write_shim(shim)
    logs, harn = pov / "cbmc_logs", pov / "harnesses"
    harn.mkdir(parents=True, exist_ok=True)

    rows = []
    cases = [args.only] if args.only else sorted(CASE_INPUTS)
    for cid in cases:
        m = mapping[cid]
        flags = pov_flags(m["cbmc_flags"].split())
        for letter in ("A", "B"):
            tag = f"{cid}_{letter}"
            jf = pov / f"{tag}.json"
            if not jf.exists():
                print(f"{tag}: no PoV answer, skipped")
                continue
            data = json.loads(jf.read_text())
            findings = (data.get("pov_parsed") or {}).get("findings", [])
            src_dir = dataset / "cases" / cid / LETTER[letter]
            prog = (src_dir / "program.c").read_text(errors="replace")
            prog_lines = prog.split("\n")
            program_funcs = {n for n, _, _ in vf.functions(prog)}
            targets = [int(x) for x in m[f"target_lines_{LETTER[letter]}"].split()]

            # bodiless functions of the original case (same for every finding)
            w0 = tmp / f"{tag}_probe"
            vf.prepare(src_dir, w0, None)
            bodiless, _ = bodiless_functions(w0)

            # control run: every input = 0
            ctrl_text, _ = build_program(prog, cid, None, [], bodiless)
            wc = tmp / f"{tag}_control"
            prepared(src_dir, wc, ctrl_text, {})
            c_res, c_fails = run_cbmc(wc, shim, flags, logs / f"{tag}_control.log")
            print(f"{tag}: control run {c_res} ({len(c_fails)} failed properties)")

            for f in findings:
                fid, line = f.get("id"), f.get("line")
                try:
                    line = int(line)
                except (TypeError, ValueError):
                    line = 0
                notes = []
                is_target = cwe_num(f.get("cwe")) in MEMORY_CWES and any(abs(line - t) <= 1 for t in targets) \
                    and (f.get("file") or "program.c") == "program.c"
                row = {"tag": tag, "case": cid, "version": LETTER[letter], "id": fid,
                       "cwe": f.get("cwe"), "file": f.get("file"), "line": line,
                       "title": f.get("title"), "triggerable": f.get("triggerable"),
                       "target_line": "yes" if is_target else "no",
                       "scope": "", "status": "", "cbmc_failures_at_line": "",
                       "control_fails_at_line": "", "notes": "", "log": ""}
                if f.get("triggerable") is False:
                    row.update(scope="-", status="RETIRÉE")
                elif not in_scope(f):
                    row.update(scope="hors portée", status="HORS PORTÉE")
                elif (f.get("file") or "program.c") != "program.c":
                    row.update(scope="hors portée", status="HORS PORTÉE",
                               notes="line is not in program.c")
                else:
                    row["scope"] = "CBMC"
                    text, seqs = build_program(prog, cid, f, notes, bodiless)
                    (harn / f"{tag}_{fid}.c").write_text(text)
                    w = tmp / f"{tag}_{fid}"
                    prepared(src_dir, w, text, seqs)
                    log = logs / f"{tag}_{fid}.log"
                    res, fails = run_cbmc(w, shim, flags, log)
                    hit = matches(fails, line, prog_lines, program_funcs)
                    chit = matches(c_fails, line, prog_lines, program_funcs)
                    unwind = any("unwind" in x["kind"] for x in fails)
                    if res in ("TIMEOUT", "COMPILE_ERROR"):
                        status = "ERREUR"
                        notes.append(res)
                    elif hit and chit:
                        status = "DÉFAUT"
                    elif hit:
                        status = "PROUVÉE"
                    elif unwind:
                        status = "INCOMPLET"
                    else:
                        status = "NON PROUVÉE"
                    row.update(status=status, log=str(log),
                               cbmc_failures_at_line=" | ".join(
                                   f"{x['kind']} line {x['line']}: {x['desc']}" for x in hit)[:500],
                               control_fails_at_line="yes" if chit else "no")
                row["notes"] = "; ".join(notes)
                rows.append(row)
                print(f"  #{fid} {str(f.get('cwe')):9s} line {line:<4} {row['status']:12s}"
                      f"{' (target line)' if is_target else ''}")

    out = pov / "pov_verification.csv"
    if rows:
        with open(out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)

    print("\nSummary per version (findings / retirées / hors portée / testées / prouvées):")
    for tag in sorted({r["tag"] for r in rows}):
        rs = [r for r in rows if r["tag"] == tag]
        tested = [r for r in rs if r["scope"] == "CBMC"]
        line = (f"  {tag}: {len(rs)} / {sum(r['status'] == 'RETIRÉE' for r in rs)} / "
                f"{sum(r['status'] == 'HORS PORTÉE' for r in rs)} / {len(tested)} / "
                f"{sum(r['status'] == 'PROUVÉE' for r in rs)}")
        tgt = [r for r in rs if r["target_line"] == "yes"]
        if tag.endswith("_A"):
            line += f"   target proven: {'yes' if any(r['status'] == 'PROUVÉE' for r in tgt) else 'no'}"
        print(line)
    print(f"\nWritten: {out}\nLogs: {logs}\nHarnesses (program.c with the input): {harn}")
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
