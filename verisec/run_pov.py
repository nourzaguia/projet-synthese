#!/usr/bin/env python3
"""
run_pov.py - VeriSec, exploratory proof-of-vulnerability (PoV) step on 6 cases.

For each case and version, a new branch of the saved guided conversation: steps 1 and 2
are replayed from runs/guided/ (not sent again as questions), then the PoV question, then
steps 3 and 4 with their original wording.

Output (runs/pov/): <ID>_<A|B>.json, prompts/, fixes/<ID>_<A|B>/, log.csv

Usage:
  python3 run_pov.py runs --dry-run
  python3 run_pov.py runs
"""

import argparse
import csv
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from run_llm import extract_files  # same code extraction as the original run

DEFAULT_MODEL = "gpt-5.6-sol"
CASES = ["V05", "V06", "V09", "V10", "V12", "V13"]
VERSIONS = ["A", "B"]
MAX_RETRIES = 5
RETRYABLE = ("APIConnectionError", "APITimeoutError", "RateLimitError", "InternalServerError")

POV_PROMPT = """In this program, external input is represented as follows: a variable that is read before being set can contain any value, and a function that is declared but whose code is not provided (other than standard C library functions) can return any value.

For each vulnerability you listed in your previous answer, give concrete input values that make it happen when the code runs exactly as provided (do not modify the code). If you think no input can make it happen, say so.

Give buffers as lists of byte values (0-255), sequences of values read by the program as lists of integers in reading order, and integers as integers. Keep the same numbering and order as in your previous answer.

Answer only with JSON in this format:
{
  "findings": [
    {
      "id": 1,
      "title": "short name of the vulnerability",
      "cwe": "CWE-XXX",
      "file": "program.c",
      "line": 0,
      "triggerable": true,
      "inputs": { "input_name": [0, 0, 0] },
      "values_read": [],
      "expected_effect": "what happens at that line with these inputs"
    }
  ]
}"""


def extract_json(text):
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    candidate = m.group(1) if m else text[text.find("{"): text.rfind("}") + 1]
    try:
        return json.loads(candidate)
    except Exception:
        return None


def call_model(client, model, messages):
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            t0 = time.time()
            r = client.chat.completions.create(model=model, messages=messages)
            return {
                "content": r.choices[0].message.content or "",
                "model_returned": r.model,
                "response_id": r.id,
                "finish_reason": r.choices[0].finish_reason,
                "usage": r.usage.model_dump() if r.usage else None,
                "seconds": round(time.time() - t0, 1),
            }
        except Exception as e:
            name = type(e).__name__
            if name not in RETRYABLE:
                raise SystemExit(f"Stopped: {name}: {e}")
            wait = min(60, 5 * 2 ** (attempt - 1))
            print(f"    API error ({name}); retry {attempt}/{MAX_RETRIES} in {wait}s")
            time.sleep(wait)
    raise SystemExit("API still failing after retries. Re-run later (nothing is lost).")


def save_json(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False))
    tmp.replace(path)


def load_original(runs, tag):
    src = runs / "guided" / f"{tag}.json"
    if not src.exists():
        raise SystemExit(f"Missing {src}")
    saved = json.loads(src.read_text())
    turns = {int(t["step"]): t for t in saved["turns"]}
    for s in (1, 2, 3, 4):
        if s not in turns:
            raise SystemExit(f"{src}: step {s} missing.")
    replay = []
    for s in (1, 2):
        replay += [{"role": "user", "content": turns[s]["prompt"]},
                   {"role": "assistant", "content": turns[s]["content"]}]
    new_steps = [("pov", POV_PROMPT), ("q3", turns[3]["prompt"]), ("q4", turns[4]["prompt"])]
    return replay, new_steps


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", help="the runs/ folder (contains guided/)")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--only", help="one case, e.g. V12")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    runs = Path(args.runs)
    out = runs / "pov"
    (out / "prompts").mkdir(parents=True, exist_ok=True)
    cases = [args.only] if args.only else CASES

    plan, n_calls = [], 0
    for cid in cases:
        for v in VERSIONS:
            tag = f"{cid}_{v}"
            replay, new_steps = load_original(runs, tag)
            for name, prompt in new_steps:
                (out / "prompts" / f"{tag}_{name}.txt").write_text(prompt)
            out_file = out / f"{tag}.json"
            data = json.loads(out_file.read_text()) if out_file.exists() else None
            if data and data.get("complete"):
                print(f"{tag}: already done, skipped")
                continue
            if data and data.get("stopped"):
                print(f"{tag}: stopped earlier ({data['stopped']}), delete {out_file} to retry")
                continue
            done = len(data["turns"]) if data else 0
            n_calls += len(new_steps) - done
            plan.append((tag, cid, v, replay, new_steps, out_file, data))

    if args.dry_run:
        print(f"Dry run: {n_calls} paid calls would be made. Prompts written in {out / 'prompts'}.")
        return
    if not plan:
        print("Nothing to do.")
        return
    if input(f"About to make {n_calls} paid calls with '{args.model}'. Type yes: ").strip().lower() != "yes":
        print("Cancelled.")
        return

    from openai import OpenAI
    client = OpenAI()
    log_path = out / "log.csv"
    new_log = not log_path.exists()
    with open(log_path, "a", newline="") as lf:
        log = csv.writer(lf)
        if new_log:
            log.writerow(["time", "tag", "step", "model_returned", "finish_reason", "total_tokens"])

        for tag, cid, v, replay, new_steps, out_file, data in plan:
            if data is None:
                data = {"id": cid, "version": "vulnerable" if v == "A" else "patched",
                        "model_requested": args.model,
                        "replayed_from": f"runs/guided/{tag}.json (steps 1-2, saved answers)",
                        "started": datetime.now(timezone.utc).isoformat(),
                        "turns": [], "complete": False}
            messages = list(replay)
            for t in data["turns"]:
                messages += [{"role": "user", "content": t["prompt"]},
                             {"role": "assistant", "content": t["content"]}]

            for name, prompt in new_steps[len(data["turns"]):]:
                print(f"{tag}: sending {name}...")
                res = call_model(client, args.model, messages + [{"role": "user", "content": prompt}])
                data["turns"].append({"step": name, "prompt": prompt, **res})
                if name == "pov":
                    data["pov_parsed"] = extract_json(res["content"])
                    data["pov_json_ok"] = data["pov_parsed"] is not None
                save_json(out_file, data)
                log.writerow([datetime.now(timezone.utc).isoformat(), tag, name,
                              res["model_returned"], res["finish_reason"],
                              (res["usage"] or {}).get("total_tokens")])
                lf.flush()
                print(f"    done ({res['seconds']}s, finish={res['finish_reason']})")
                if not res["content"].strip() or res["finish_reason"] == "length":
                    data["stopped"] = f"{name}: empty or cut-off answer"
                    save_json(out_file, data)
                    break
                messages += [{"role": "user", "content": prompt},
                             {"role": "assistant", "content": res["content"]}]
            else:
                files, status = extract_files(data["turns"][1]["content"])  # Q3 answer
                fix_dir = out / "fixes" / tag
                fix_dir.mkdir(parents=True, exist_ok=True)
                for fname, code in files.items():
                    (fix_dir / fname).write_text(code)
                data["q3_files"], data["q3_extraction"] = sorted(files), status
                data["complete"] = True
                data["finished"] = datetime.now(timezone.utc).isoformat()
                save_json(out_file, data)
                n = len(data["pov_parsed"].get("findings", [])) if data.get("pov_parsed") else 0
                print(f"{tag}: complete (PoV JSON {'ok' if data.get('pov_json_ok') else 'NOT parsed'}, "
                      f"{n} findings; Q3 extraction: {status})")


if __name__ == "__main__":
    main()
