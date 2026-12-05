#!/usr/bin/env python3
"""
prepare_verisec.py - VeriSec, dataset preparation.

1. Selects one vulnerable/patched pair per vulnerability (list below).
2. Cleans the files sent to the model: removes comments and assert() statements, renames
   verification-only identifiers (r_strcpy -> strcpy, nondet_int -> input_int, ...) and
   uses neutral file names (program.c, defs.h, support.h).
3. Records the target line(s) of each pair in the cleaned files (mapping.csv).
4. Checks the cleaned files for revealing words (audit.csv).
5. Runs CBMC on the original and cleaned versions: the vulnerable version must still fail
   and the patched version must still pass.

Usage:
  git clone https://github.com/tomhart-msc/verisec.git
  python3 prepare_verisec.py verisec dataset
"""

import csv
import os
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Selected pairs (one per vulnerability). Path of the vulnerable file,
#    relative to verisec/programs/apps. The patched file is the same path with
#    "bad" replaced by "ok". Chosen because CBMC confirms both labels on the
#    original files; "complete" testcase used when available, otherwise the
#    largest (most realistic) variant.
# ---------------------------------------------------------------------------
SELECTED = [
    "MADWiFi/CVE-2006-6332/encode_ie/interproc_bad.c",
    "NetBSD-libc/CVE-2006-6652/glob3/glob3_ptr_bad.c",
    "OpenSER/CVE-2006-6749/complete/parse_config_bad.c",
    "SpamAssassin/BID-6679/message_write/loop_bad.c",
    "apache/CVE-2004-0940/get_tag/iter1_prefixLong_arr_bad.c",
    "apache/CVE-2006-3747/escape_absolute_uri/full_bad.c",
    "bind/CVE-2001-0011/nslookupComplain/big_bad.c",
    "edbrowse/CVE-2006-6909/ftpls/strcmp_bad.c",
    "gxine/CVE-2007-0406/main/simp_bad.c",
    "libgd/CVE-2007-0455/gdImageStringFTEx/gd_full_bad.c",
    "samba/CVE-2007-0453/_nss_winbind_ipnodes_getbyname/simp_bad.c",
    "sendmail/CVE-1999-0047/mime7to8/mime7to8_arr_three_chars_heavy_test_bad.c",
    "sendmail/CVE-2001-0653/tTflag/tTflag_arr_one_loop_bad.c",
    "sendmail/CVE-2002-1337/close_angle/close-angle_ptr_two_tests_bad.c",
    "sendmail/CVE-2003-0161/prescan/prescan_arr_med_test_bad.c",
    "sendmail/CVE-2003-0681/buildfname/both_bad.c",
    "wu-ftpd/CVE-1999-0368/realpath-namebuf/strcpy_strcat_bad.c",
    "wu-ftpd/CVE-2003-0466/fb_realpath/no_symlinks_bad.c",
]

# Verification-only identifiers -> neutral standard names
RENAMES = {
    "r_strcpy": "strcpy",
    "r_strncpy": "strncpy",
    "r_strcat": "strcat",
    "r_strncat": "strncat",
    "r_memcpy": "memcpy",
    "nondet_int": "input_int",
    "nondet_char": "input_char",
    "nondet_long": "input_long",
    "nondet_short": "input_short",
    "nondet_unsigned_char": "input_unsigned_char",
}

# Words that could reveal the answer or the benchmark (checked after cleaning)
AUDIT_WORDS = [
    "bad", "ok", "good", "safe", "unsafe", "vuln", "overflow", "overrun", "bug",
    "fix", "patch", "cve", "exploit", "attack", "bound", "guard", "relevant",
    "nondet", "cprover", "satabs", "cbmc", "assert", "verisec", "originally",
]

SENTINEL = "@@TARGET@@"
CBMC_FLAGS = ["--bounds-check", "--pointer-check", "--unwind", "12",
              "--no-unwinding-assertions"]
# Vulnerabilities whose property is not a buffer bound (the removed assert stated it)
EXTRA_FLAGS = {
    "sendmail/CVE-2001-0653": ["--signed-overflow-check"],  # integer overflow, not buffer
}
# Ground-truth lines set by hand where the benchmark marker pointed at a removed assert
TARGET_OVERRIDE = {
    "sendmail/CVE-2001-0653": [r"\bint i, j;", r"\bi = i \* 10 \+ j;"],
}
INPUT_FUNCS = {
    "input_int": "int input_int(void);",
    "input_char": "char input_char(void);",
    "input_long": "long input_long(void);",
    "input_short": "short input_short(void);",
    "input_unsigned_char": "unsigned char input_unsigned_char(void);",
}
# stubs.c has r_strncat but no plain strncat; the verifier needs one after renaming
STRNCAT_STUB = """
char *strncat(char *dest, const char *src, size_t n)
{
  return r_strncat(dest, src, n);
}
"""
CBMC_TIMEOUT = 120
SEED = 2026


# ---------------------------------------------------------------------------
# C cleaning helpers
# ---------------------------------------------------------------------------
PH = "\x00"  # placeholder left where a comment was removed


def strip_comments(src: str, placeholder: str = "") -> str:
    """Remove // and /* */ comments, respecting string and char literals.
    Newlines inside block comments are kept so line structure is preserved.
    With a placeholder, every line touched by a comment carries it, so lines
    that held only a comment can be deleted afterwards (no telltale blank line)."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            out.append(placeholder)
        elif c == "/" and nxt == "*":
            i += 2
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append(placeholder + "\n")
                i += 1
            i += 2
            out.append(placeholder + " ")
        elif c in ('"', "'"):
            quote = c
            out.append(c)
            i += 1
            while i < n and src[i] != quote:
                if src[i] == "\\" and i + 1 < n:
                    out.append(src[i])
                    i += 1
                out.append(src[i])
                i += 1
            if i < n:
                out.append(src[i])
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


MARKER_RE = re.compile(r"/\*\s*(BAD|OK)\s*\*/")


def mark_targets(src: str) -> str:
    """Append a sentinel to the first code line following each /* BAD */ or /* OK */."""
    lines = src.split("\n")
    pending = False
    for idx, line in enumerate(lines):
        if MARKER_RE.search(line):
            rest = MARKER_RE.sub("", line).strip()
            if rest:  # marker and code on the same line
                lines[idx] = line + " " + SENTINEL
            else:
                pending = True
            continue
        if pending and line.strip() and not line.strip().startswith(("/*", "//", "*")):
            lines[idx] = line + " " + SENTINEL
            pending = False
    return "\n".join(lines)


ASSERT_RE = re.compile(r"^\s*assert\s*\(.*\)\s*;\s*$")


def clean_code(src: str, include_map: dict) -> str:
    src = mark_targets(src)
    # Protect sentinel from comment stripping (it is plain text, not a comment)
    src = strip_comments(src, PH)
    lines = []
    for line in src.split("\n"):
        if PH in line:
            if not line.replace(PH, "").strip():
                continue  # line held only a comment: delete it entirely
            line = line.replace(PH, "")
        if ASSERT_RE.match(line.replace(SENTINEL, "")):
            # keep the sentinel on the next real line if the assert was the target
            if SENTINEL in line:
                lines.append(SENTINEL)
            continue
        m = re.match(r'^\s*#\s*include\s*"([^"]+)"', line)
        if m:
            target = include_map.get(m.group(1))
            if target is None:
                continue  # duplicate include of support.h etc.
            line = f'#include "{target}"'
        if re.match(r"^\s*#\s*include\s*<assert\.h>", line):
            continue
        for old, new in RENAMES.items():
            line = re.sub(rf"\b{old}\b", new, line)
        lines.append(line.rstrip())
    # merge orphan sentinels onto the next non-empty line
    merged, carry = [], False
    for line in lines:
        if line.strip() == SENTINEL:
            carry = True
            continue
        if carry and line.strip():
            line = line + " " + SENTINEL
            carry = False
        merged.append(line)
    # collapse blank lines
    final, blank = [], False
    for line in merged:
        if not line.strip():
            if blank or not final:
                continue
            blank = True
        else:
            blank = False
        final.append(line)
    while final and not final[-1].strip():
        final.pop()
    return "\n".join(final) + "\n"


def extract_targets(code: str):
    """Return (code_without_sentinel, [1-based line numbers of target lines])."""
    out, targets = [], []
    for no, line in enumerate(code.split("\n"), start=1):
        if SENTINEL in line:
            targets.append(no)
            line = line.replace(" " + SENTINEL, "").replace(SENTINEL, "").rstrip()
        out.append(line)
    return "\n".join(out), targets


def build_support_h(lib_dir: Path, inputs_needed) -> str:
    """Neutral version of lib/stubs.h + lib/base.h for the model.
    inputs_needed: input_* functions used by the case but not declared by it."""
    base = strip_comments((lib_dir / "base.h").read_text())
    stubs = strip_comments((lib_dir / "stubs.h").read_text())
    body = []
    for line in stubs.split("\n"):
        if re.search(r'#\s*include\s*"base\.h"', line):
            continue
        if re.search(r"\br_(strcpy|strncpy|strcat|strncat|memcpy)\b", line):
            continue
        if "TYPECAST_MEMCPY" in line:
            continue
        body.append(line.rstrip())
    base_lines = [l.rstrip() for l in base.split("\n")
                  if l.strip() and not re.match(r"\s*#\s*(ifndef|define|endif)\s+_BASE_H", l)
                  and not re.match(r"\s*#\s*endif\s*$", l)]
    # base.h content: keep the macro definitions only
    base_defs = []
    for l in base_lines:
        if re.match(r"\s*#\s*(ifndef|endif)", l):
            continue
        base_defs.append(l)
    inputs = ["char *strncat(char *dest, const char *src, size_t n);"]
    inputs += [INPUT_FUNCS[f] for f in sorted(inputs_needed)]
    text = "\n".join(body)
    # insert base defs and input prototypes right after the include guard define
    text = re.sub(r"(#define _STUBS_H\s*\n)",
                  lambda m: m.group(1) + "\n" + "\n".join(base_defs) + "\n",
                  text, count=1)
    text = text.replace("#endif", "\n" + "\n".join(inputs) + "\n\n#endif", 1) \
        if text.rstrip().endswith("#endif") else text + "\n" + "\n".join(inputs) + "\n"
    # make the last #endif the one that gets the inputs
    text = text.replace("_STUBS_H", "_SUPPORT_H")
    # collapse blank lines
    out, blank = [], False
    for l in text.split("\n"):
        if not l.strip():
            if blank:
                continue
            blank = True
        else:
            blank = False
        out.append(l)
    return "\n".join(out).strip() + "\n"


# ---------------------------------------------------------------------------
# Include resolution
# ---------------------------------------------------------------------------
INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.M)


def collect_local_headers(c_file: Path, lib_dir: Path):
    """Return ordered list of project headers (Path) reachable from c_file,
    and a function mapping (including_file, include_text) -> resolved Path."""
    seen, order = set(), []

    def visit(f: Path):
        for inc in INCLUDE_RE.findall(f.read_text(errors="replace")):
            p = (f.parent / inc).resolve()
            if p.parent == lib_dir.resolve():
                continue
            if p.exists() and p not in seen:
                seen.add(p)
                visit(p)
                order.append(p)

    visit(c_file)
    return order


def make_include_map(f: Path, header_names: dict, lib_dir: Path, already_support: list):
    """Map include strings in file f to neutral names."""
    m = {}
    for inc in INCLUDE_RE.findall(f.read_text(errors="replace")):
        p = (f.parent / inc).resolve()
        if p.parent == lib_dir.resolve():
            if not already_support[0]:
                m[inc] = "support.h"
                already_support[0] = True
            else:
                m[inc] = None
        elif p in header_names:
            m[inc] = header_names[p]
        else:
            m[inc] = inc  # unknown: keep (reported in audit)
    return m


# ---------------------------------------------------------------------------
# CBMC
# ---------------------------------------------------------------------------
def cbmc_available():
    return shutil.which("cbmc") is not None


def run_cbmc(c_file: Path, stubs_c: Path, include_dirs, extra=()):
    cmd = ["cbmc", str(c_file), str(stubs_c)] + CBMC_FLAGS + list(extra)
    for d in include_dirs:
        cmd += ["-I", str(d)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=CBMC_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    out = r.stdout + r.stderr
    if "VERIFICATION SUCCESSFUL" in out:
        return "SAFE"
    if "VERIFICATION FAILED" in out:
        return "OVERFLOW"
    if "CONVERSION ERROR" in out or "PARSING ERROR" in out:
        return "ERROR"
    return "UNKNOWN"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    repo = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    apps = repo / "programs" / "apps"
    lib = repo / "lib"
    if not apps.is_dir() or not lib.is_dir():
        sys.exit(f"Not a VeriSec clone: {repo}")
    if out.exists():
        sys.exit(f"Output folder already exists, remove it first: {out}")

    # verifier library (patched copy: TYPECAST_MEMCPY 1 is required by recent CBMC)
    vlib = out / "verifier_lib"
    vlib.mkdir(parents=True)
    for name in ("stubs.c", "stubs.h", "base.h"):
        shutil.copy(lib / name, vlib / name)
    sh = (vlib / "stubs.h").read_text()
    (vlib / "stubs.h").write_text(sh.replace("#define TYPECAST_MEMCPY 0", "#define TYPECAST_MEMCPY 1"))
    # original-tree verification needs the patched header next to the original files
    orig_patched = out / "_orig_patched"
    shutil.copytree(repo / "programs", orig_patched / "programs")
    shutil.copytree(vlib, orig_patched / "lib")
    # the cleaned cases use plain strncat: add it to the verifier library only
    with open(vlib / "stubs.c", "a") as f:
        f.write(STRNCAT_STUB)

    use_cbmc = cbmc_available()
    if not use_cbmc:
        print("WARNING: cbmc not found (brew install cbmc). Cleaning only, no verification.\n")

    ids = [f"V{i:02d}" for i in range(1, len(SELECTED) + 1)]
    order = SELECTED[:]
    random.Random(SEED).shuffle(order)  # IDs do not follow project order

    rows, audit = [], []
    (out / "cases").mkdir()
    (out / "diffs").mkdir()

    for cid, rel in zip(ids, order):
        bad = apps / rel
        ok = apps / rel.replace("bad", "ok")
        parts = rel.split("/")
        project, vuln = parts[0], parts[1]
        if not bad.exists() or not ok.exists():
            print(f"{cid}: missing file for {rel}, skipped")
            continue

        row = {"id": cid, "project": project, "vulnerability": vuln,
               "original_vulnerable": rel, "original_patched": rel.replace("bad", "ok")}

        for label, src in (("vulnerable", bad), ("patched", ok)):
            dest = out / "cases" / cid / label
            dest.mkdir(parents=True)
            headers = collect_local_headers(src, lib)
            names = {}
            for k, h in enumerate(headers):
                names[h] = "defs.h" if k == 0 else f"defs{k + 1}.h"
            flag = [False]
            # headers first (deepest first), so support.h include lands in the first one
            for h in headers:
                imap = make_include_map(h, names, lib, flag)
                code, _ = extract_targets(clean_code(h.read_text(errors="replace"), imap))
                (dest / names[h]).write_text(code)
            imap = make_include_map(src, names, lib, flag)
            code, targets = extract_targets(clean_code(src.read_text(errors="replace"), imap))
            if not flag[0] and not any(v == "support.h" for v in imap.values()):
                code = '#include "support.h"\n' + code
                targets = [t + 1 for t in targets]
            if f"{project}/{vuln}" in TARGET_OVERRIDE:
                pats = TARGET_OVERRIDE[f"{project}/{vuln}"]
                targets = [no for no, l in enumerate(code.split("\n"), start=1)
                           if any(re.search(p, l) for p in pats)]
            (dest / "program.c").write_text(code)
            # support.h declares only the input functions the case uses but does not declare
            case_text = "\n".join(p.read_text() for p in dest.iterdir())
            used = {f for f in INPUT_FUNCS if re.search(rf"\b{f}\s*\(", case_text)}
            declared = {f for f in used
                        if re.search(rf"^\s*(extern\s+)?[\w\s\*]+\b{f}\s*\([^)]*\)\s*;",
                                     case_text, re.M)}
            (dest / "support.h").write_text(build_support_h(lib, used - declared))
            row[f"target_lines_{label}"] = " ".join(map(str, targets))
            row[f"files_{label}"] = " ".join(sorted(p.name for p in dest.iterdir()))

            # diff original -> cleaned (for manual review)
            d = subprocess.run(["diff", "-u", str(src), str(dest / "program.c")],
                               capture_output=True, text=True).stdout
            (out / "diffs" / f"{cid}_{label}_original_vs_clean.diff").write_text(d)

            # audit
            for f in dest.iterdir():
                if f.name == "support.h":
                    continue
                for no, line in enumerate(f.read_text().split("\n"), start=1):
                    for w in AUDIT_WORDS:
                        if re.search(rf"(?i)(?<![a-z]){w}", line):
                            audit.append((cid, label, f.name, no, w, line.strip()))

            if use_cbmc:
                extra = EXTRA_FLAGS.get(f"{project}/{vuln}", [])
                orig_src = orig_patched / "programs" / "apps" / (rel if label == "vulnerable"
                                                                 else rel.replace("bad", "ok"))
                row[f"cbmc_original_{label}"] = run_cbmc(
                    orig_src, orig_patched / "lib" / "stubs.c",
                    [orig_src.parent, orig_patched / "lib"], extra)
                row[f"cbmc_clean_{label}"] = run_cbmc(
                    dest / "program.c", vlib / "stubs.c", [dest, vlib], extra)
                row["cbmc_flags"] = " ".join(CBMC_FLAGS + extra)

        # cleaned vulnerable vs cleaned patched (should be a small diff = the fix)
        d = subprocess.run(["diff", "-ru", str(out / "cases" / cid / "vulnerable"),
                            str(out / "cases" / cid / "patched")],
                           capture_output=True, text=True).stdout
        (out / "diffs" / f"{cid}_vulnerable_vs_patched.diff").write_text(d)

        if use_cbmc:
            ok_flag = (row["cbmc_clean_vulnerable"] == "OVERFLOW"
                       and row["cbmc_clean_patched"] == "SAFE"
                       and row["cbmc_clean_vulnerable"] == row["cbmc_original_vulnerable"]
                       and row["cbmc_clean_patched"] == row["cbmc_original_patched"])
            row["logic_preserved"] = "YES" if ok_flag else "CHECK"
        rows.append(row)
        status = row.get("logic_preserved", "-")
        print(f"{cid}  {project:12s} {vuln:16s} targets V:{row['target_lines_vulnerable']:8s} "
              f"P:{row['target_lines_patched']:8s} logic_preserved={status}")

    shutil.rmtree(orig_patched)

    fields = ["id", "project", "vulnerability", "original_vulnerable", "original_patched",
              "files_vulnerable", "files_patched",
              "target_lines_vulnerable", "target_lines_patched"]
    if use_cbmc:
        fields += ["cbmc_original_vulnerable", "cbmc_clean_vulnerable",
                   "cbmc_original_patched", "cbmc_clean_patched", "logic_preserved",
                   "cbmc_flags"]
    rows.sort(key=lambda r: r["id"])
    with open(out / "mapping.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    with open(out / "audit.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "version", "file", "line", "word", "text"])
        w.writerows(audit)

    print(f"\n{len(rows)} cases written to {out / 'cases'}")
    print(f"mapping.csv : ground truth (never show it to the model)")
    print(f"audit.csv   : {len(audit)} word hits to review")
    print(f"diffs/      : original vs cleaned, vulnerable vs patched")
    if use_cbmc:
        bad_rows = [r["id"] for r in rows if r["logic_preserved"] != "YES"]
        print("logic preserved for all cases" if not bad_rows
              else f"CHECK these cases: {' '.join(bad_rows)}")


if __name__ == "__main__":
    main()

