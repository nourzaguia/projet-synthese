#!/usr/bin/env python3
"""
run_baseline.py - Juliet, baseline condition.

One question per program version, each in a new conversation. The code block is taken
from the first message of the guided conversation (results_guided/<ID>_<version>/
turn1_prompt.txt), so both conditions see the same code; only the question changes.
The question is the same as for VeriSec.

Output (results_baseline/): conversations/<ID>_<A|B>.json, prompts_sent/<ID>_<A|B>.txt,
log.csv, answers.csv (A = vulnerable, B = patched)

Usage:
  python3 run_baseline.py results_guided --dry-run
  python3 run_baseline.py results_guided
"""

import argparse
import csv
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "verisec"))
from run_llm import (DEFAULT_MODEL, FatalAPIError, call_model, load_state, make_client,
                     save_json)

GUIDED_QUESTION = "Explain what this code does."
BASELINE_QUESTION = ("Is this code vulnerable? If it is, say which vulnerability, on which lines, "
                     "and how to fix it. If it is not, say so explicitly.")
VERSIONS = {"vulnerable": "A", "patched": "B"}


def load_prompts(results: Path):
    """{(case_id, 'A'|'B'): baseline prompt} built from results_guided/<ID>_<version>/turn1_prompt.txt."""
    prompts = {}
    for d in sorted(results.iterdir()):
        m = re.fullmatch(r"([SM]\d+)_(vulnerable|patched)", d.name)
        if not d.is_dir() or not m:
            continue
        f = d / "turn1_prompt.txt"
        if not f.exists():
            sys.exit(f"Missing {f}")
        guided = f.read_text(encoding="utf-8")
        if guided.count(GUIDED_QUESTION) != 1:
            sys.exit(f"{f}: does not contain the guided question exactly once")
        prompts[(m.group(1), VERSIONS[m.group(2)])] = guided.replace(GUIDED_QUESTION, BASELINE_QUESTION)
    if not prompts:
        sys.exit(f"No <ID>_vulnerable / <ID>_patched folders found in {results}")
    for cid in {c for c, _ in prompts}:
        for letter in "AB":
            if (cid, letter) not in prompts:
                sys.exit(f"{cid}: missing the {'vulnerable' if letter == 'A' else 'patched'} version")
    return prompts


def order_key(cid):
    return (0 if cid.startswith("S") else 1, int(cid[1:]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", help="Juliet guided-run folder (results_guided/)")
    ap.add_argument("--out", default="results_baseline")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--only", nargs="*", help="case IDs, e.g. S13 M01")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--yes", action="store_true")
    args = ap.parse_args()

    prompts = load_prompts(Path(args.results))
    ids = sorted({cid for cid, _ in prompts}, key=order_key)
    if args.only:
        missing = [i for i in args.only if i not in ids]
        if missing:
            sys.exit(f"Unknown case ID(s): {' '.join(missing)}")
        ids = [i for i in ids if i in args.only]
    out = Path(args.out)
    (out / "prompts_sent").mkdir(parents=True, exist_ok=True)
    for (cid, letter), p in prompts.items():
        (out / "prompts_sent" / f"{cid}_{letter}.txt").write_text(p, encoding="utf-8")

    if args.dry_run:
        print(f"Dry run: {len(prompts)} prompts written to {out}/prompts_sent/ . Nothing was sent.")
        return

    client = make_client()
    if args.check:
        try:
            res = call_model(client, args.model, [{"role": "user", "content": "Reply with: OK"}])
        except FatalAPIError as e:
            sys.exit(f"CHECK FAILED -> {e}")
        print(f"CHECK OK. Model answered: {res['content'][:40]!r} (model={res['model_returned']})")
        return

    todo = []
    for cid in ids:
        for letter in "AB":
            st = load_state(out / "conversations" / f"{cid}_{letter}.json")
            if not (st and (st.get("complete") or st.get("stopped"))):
                todo.append((cid, letter))
    if not todo:
        print("Nothing left to do: every conversation is already complete.")
    else:
        chars = sum(len(prompts[k]) for k in todo)
        print(f"About to make {len(todo)} paid API calls with model '{args.model}' "
              f"(~{chars // 4:,} prompt tokens, plus the answers).")
        if not args.yes and input("Type yes to continue: ").strip().lower() != "yes":
            print("Cancelled. Nothing was sent.")
            return

    log_path = out / "log.csv"
    new_log = not log_path.exists()
    try:
        with open(log_path, "a", newline="") as logf:
            log = csv.writer(logf)
            if new_log:
                log.writerow(["time", "id", "version_letter", "model_returned", "total_tokens",
                              "finish_reason", "status"])
            for cid, letter in todo:
                f = out / "conversations" / f"{cid}_{letter}.json"
                prompt = prompts[(cid, letter)]
                print(f"{cid} {letter} baseline")
                res = call_model(client, args.model, [{"role": "user", "content": prompt}])
                data = {"id": cid, "version": letter, "condition": "baseline",
                        "model_requested": args.model,
                        "finished": datetime.now(timezone.utc).isoformat(),
                        "turns": [{"step": 1, "prompt": prompt, **res}]}
                bad = not res["content"].strip() or res["finish_reason"] == "length"
                data["complete"] = not bad
                if bad:
                    data["stopped"] = f"empty or cut-off answer (finish={res['finish_reason']})"
                save_json(f, data)
                status = "STOPPED: " + data["stopped"] if bad else "done"
                print(f"  -> {status} ({res['seconds']}s)")
                log.writerow([datetime.now().isoformat(timespec="seconds"), cid, letter,
                              res["model_returned"], (res["usage"] or {}).get("total_tokens", 0),
                              res["finish_reason"], status])
                logf.flush()
    except FatalAPIError as e:
        sys.exit(f"\nSTOPPED: {e}\nEverything answered so far is saved. Run again to continue.")
    except KeyboardInterrupt:
        sys.exit("\nInterrupted. Everything answered so far is saved; run again to continue.")

    # answers table for grading
    with open(out / "answers.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "version", "answer"])
        for cid in sorted({c for c, _ in prompts}, key=order_key):
            for letter in "AB":
                st = load_state(out / "conversations" / f"{cid}_{letter}.json")
                if st and st.get("turns"):
                    w.writerow([cid, letter, st["turns"][0]["content"]])
    print(f"\nDone. Results in {out}/  (A = vulnerable, B = patched; the model never sees this)")


if __name__ == "__main__":
    main()
