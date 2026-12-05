#!/usr/bin/env python3
"""
run_llm.py - VeriSec, guided and baseline conditions.

guided  : four questions in one conversation (same wording as for Juliet)
baseline: one question
Each program version is sent in a new conversation, with neutral file names only.
Answers are saved after each call; an interrupted run resumes where it stopped.

Output (runs/): guided/ and baseline/ (JSON), prompts_sent/, fixes/<ID>_<A|B>/ (code
returned at step 3), log.csv (A = vulnerable, B = patched)

Usage:
  python3 run_llm.py dataset --dry-run
  python3 run_llm.py dataset
"""

import argparse
import csv
import json
import os
import re
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_MODEL = "gpt-5.6-sol"

ROLE = "You are a security analyst reviewing source code."

# --- Guided approach: same 4 messages as the Juliet experiment -----------------
# Only addition: one neutral formatting line at step 3 so the code can be extracted
# automatically (it says nothing about what to look for).
GUIDED_STEPS = [
    ROLE + " Explain what this code does.\n"
    "The following files belong to the same project and may interact with each other.\n\n"
    "{code}",

    "What security vulnerabilities could be present in this code? For each one, say on which "
    "lines it is located and give its CWE number if you know it. If there is none, say so "
    "explicitly.",

    "Provide a corrected version of the code that fixes the vulnerabilities you identified "
    "(complete code, all files). If you identified none, return the code unchanged.\n"
    "Put each file in its own code block, with the file name on the line just before the block.",

    "Verify your correction: is each vulnerability really fixed, is the original functionality "
    "preserved, and did the correction introduce any new problem?",
]

# --- Baseline: one general question -------------------------------------------
BASELINE_PROMPT = (
    ROLE + " Is this code vulnerable? If it is, say which vulnerability, on which lines, "
    "and how to fix it. If it is not, say so explicitly.\n"
    "The following files belong to the same project and may interact with each other.\n\n"
    "{code}"
)

VERSIONS = {"vulnerable": "A", "patched": "B"}   # letters used in output file names
MAX_RETRIES = 5
# Errors that retrying cannot fix: the run stops at once.
FATAL_ERRORS = {"AuthenticationError", "PermissionDeniedError", "NotFoundError",
                "BadRequestError", "UnprocessableEntityError"}
# Only temporary problems are retried (network, timeout, rate limit, OpenAI server error).
# Any other error stops the run.
RETRYABLE_ERRORS = {"APIConnectionError", "APITimeoutError", "RateLimitError",
                    "InternalServerError", "ConflictError"}


class FatalAPIError(Exception):
    pass


class BadAnswer(Exception):
    pass


# ---------------------------------------------------------------------------
def build_code_block(version_dir: Path) -> str:
    """Concatenate the case files with neutral names only. Order: program.c, defs*.h, support.h."""
    files = sorted(version_dir.iterdir(), key=lambda p: (
        0 if p.name == "program.c" else 2 if p.name == "support.h" else 1, p.name))
    parts = []
    for f in files:
        parts.append(f"--- {f.name} ---\n```c\n{f.read_text().rstrip()}\n```")
    return "\n\n".join(parts)


def build_steps(condition: str, version_dir: Path):
    code = build_code_block(version_dir)
    if condition == "guided":
        return [s.replace("{code}", code) for s in GUIDED_STEPS]
    return [BASELINE_PROMPT.replace("{code}", code)]


FENCE_RE = re.compile(r"```[a-zA-Z0-9+]*[ \t]*\n(.*?)```", re.S)
NAME_RE = re.compile(r"\b([A-Za-z_][\w\-]*\.(?:c|h))\b")


def extract_files(answer: str):
    """Return {filename: code} from a step-3 answer, plus a status string."""
    files, unnamed = {}, []
    for m in FENCE_RE.finditer(answer):
        code = m.group(1)
        before = answer[:m.start()].rstrip().split("\n")[-3:]
        name = None
        for line in reversed(before):
            found = NAME_RE.findall(line)
            if found:
                name = found[-1]
                break
        if name is None:
            first = code.strip().split("\n")[0] if code.strip() else ""
            if first.startswith(("//", "/*")):
                found = NAME_RE.findall(first)
                if found:
                    name = found[0]
        if name is None:
            unnamed.append(code)
        else:
            files[name] = code
    if not files and len(unnamed) == 1:
        files["program.c"] = unnamed[0]
        return files, "single unnamed block -> program.c"
    for k, code in enumerate(unnamed, start=1):
        files[f"unnamed_{k}.c"] = code
    status = "ok" if files and not unnamed else ("no code" if not files else "some unnamed blocks")
    return files, status


# ---------------------------------------------------------------------------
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
            if name not in RETRYABLE_ERRORS:
                # wrong key/model, bad request, or a bug in the local Python setup:
                # retrying cannot help -> stop at once and show the full error
                detail = "" if name in FATAL_ERRORS else "\n" + traceback.format_exc()
                raise FatalAPIError(f"{name}: {e}{detail}")
            wait = min(60, 5 * 2 ** (attempt - 1))
            print(f"    API error ({name}: {e}); retry {attempt}/{MAX_RETRIES} in {wait}s")
            time.sleep(wait)
    raise FatalAPIError("API still failing after retries (network or rate limit). Re-run later.")


def save_json(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False))
    tmp.replace(path)  # atomic: a crash never leaves a half-written file


def load_state(out_file: Path):
    if out_file.exists():
        return json.loads(out_file.read_text())
    return None


def run_conversation(client, model, condition, cid, version, version_dir, out, dry_run):
    tag = f"{cid}_{VERSIONS[version]}"
    out_file = out / condition / f"{tag}.json"
    steps = build_steps(condition, version_dir)

    for i, prompt in enumerate(steps, start=1):
        p = out / "prompts_sent" / condition / f"{tag}_step{i}.txt"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(prompt)
    if dry_run:
        return None, "dry run (prompts written)"

    data = load_state(out_file)
    if data and data.get("complete"):
        return data, "skipped (done)"
    if data and data.get("stopped"):
        return data, f"skipped (stopped earlier: {data['stopped']}) - delete {out_file} to retry"
    if data:
        # resume: the saved prompts must be exactly the ones we would send now
        for t in data["turns"]:
            if t["prompt"] != steps[t["step"] - 1]:
                raise SystemExit(f"{out_file}: saved prompt differs from current prompt. "
                                 f"Did the dataset or the script change? Stop and check.")
        if data.get("model_requested") != model:
            raise SystemExit(f"{out_file} was started with model {data['model_requested']}, "
                             f"not {model}. Use the same --model.")
    else:
        data = {"id": cid, "version": version, "condition": condition, "model_requested": model,
                "started": datetime.now(timezone.utc).isoformat(), "turns": [], "complete": False}

    messages = []
    for t in data["turns"]:
        messages += [{"role": "user", "content": t["prompt"]},
                     {"role": "assistant", "content": t["content"]}]
    first = len(data["turns"]) + 1
    if first > 1:
        print(f"    resuming at step {first} (steps 1-{first - 1} already paid and saved)")

    for i in range(first, len(steps) + 1):
        prompt = steps[i - 1]
        res = call_model(client, model, messages + [{"role": "user", "content": prompt}])
        data["turns"].append({"step": i, "prompt": prompt, **res})
        save_json(out_file, data)  # saved immediately after every paid answer
        print(f"    step {i} done ({res['seconds']}s, finish={res['finish_reason']})")
        if not res["content"].strip() or res["finish_reason"] == "length":
            data["stopped"] = f"step {i}: empty or cut-off answer (finish={res['finish_reason']})"
            save_json(out_file, data)
            return data, "STOPPED: " + data["stopped"]
        messages += [{"role": "user", "content": prompt},
                     {"role": "assistant", "content": res["content"]}]

    data["complete"] = True
    data["finished"] = datetime.now(timezone.utc).isoformat()
    if condition == "guided":
        files, status = extract_files(data["turns"][2]["content"])
        fix_dir = out / "fixes" / tag
        fix_dir.mkdir(parents=True, exist_ok=True)
        for name, code in files.items():
            (fix_dir / name).write_text(code)
        data["step3_files"] = sorted(files)
        data["step3_extraction"] = status
    save_json(out_file, data)
    return data, "done"


# ---------------------------------------------------------------------------
def plan(cases_dir, ids, conditions, out):
    """Count the paid calls still to do."""
    calls, convs, chars = 0, 0, 0
    for cid in ids:
        for version in VERSIONS:
            for cond in conditions:
                tag = f"{cid}_{VERSIONS[version]}"
                st = load_state(out / cond / f"{tag}.json")
                if st and (st.get("complete") or st.get("stopped")):
                    continue
                steps = build_steps(cond, cases_dir / cid / version)
                done = len(st["turns"]) if st else 0
                calls += len(steps) - done
                convs += 1
                chars += sum(len(s) for s in steps[done:])
    return convs, calls, chars


def make_client():
    try:
        from openai import OpenAI
    except ImportError:
        sys.exit("Install the SDK first:  pip install openai")
    if not os.environ.get("OPENAI_API_KEY"):
        sys.exit("OPENAI_API_KEY is not set")
    return OpenAI()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", help="folder created by prepare_verisec.py")
    ap.add_argument("--out", default="runs")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--condition", choices=["guided", "baseline", "both"], default="both")
    ap.add_argument("--only", nargs="*", help="case IDs, e.g. V11 V03")
    ap.add_argument("--dry-run", action="store_true", help="write prompts, call nothing (free)")
    ap.add_argument("--check", action="store_true", help="one tiny call to test key and model")
    ap.add_argument("--yes", action="store_true", help="skip the confirmation question")
    args = ap.parse_args()

    cases_dir = Path(args.dataset) / "cases"
    if not cases_dir.is_dir():
        sys.exit(f"No cases folder in {args.dataset}")
    out = Path(args.out)
    out.mkdir(exist_ok=True)

    conditions = ["guided", "baseline"] if args.condition == "both" else [args.condition]
    ids = sorted(p.name for p in cases_dir.iterdir() if p.is_dir())
    if args.only:
        missing = [i for i in args.only if i not in ids]
        if missing:
            sys.exit(f"Unknown case ID(s): {' '.join(missing)}")
        ids = [i for i in ids if i in args.only]

    if args.check:
        client = make_client()
        try:
            res = call_model(client, args.model, [{"role": "user", "content": "Reply with: OK"}])
        except FatalAPIError as e:
            sys.exit(f"CHECK FAILED -> {e}")
        print(f"CHECK OK. Model answered: {res['content'][:40]!r}  (model={res['model_returned']}, "
              f"finish={res['finish_reason']}, tokens={(res['usage'] or {}).get('total_tokens')})")
        return

    client = None
    if not args.dry_run:
        client = make_client()
        convs, calls, chars = plan(cases_dir, ids, conditions, out)
        if calls == 0:
            print("Nothing left to do: every conversation is already complete.")
            return
        print(f"About to make {calls} paid API calls ({convs} conversations) with model "
              f"'{args.model}'.\nNew prompt text: ~{chars // 4:,} tokens (rough estimate; in "
              f"multi-turn conversations the history is re-sent at each step, plus the answers).")
        if not args.yes and input("Type yes to continue: ").strip().lower() != "yes":
            print("Cancelled. Nothing was sent.")
            return

    log_path = out / "log.csv"
    new_log = not log_path.exists()
    try:
        with open(log_path, "a", newline="") as logf:
            log = csv.writer(logf)
            if new_log:
                log.writerow(["time", "id", "version_letter", "condition", "model_requested",
                              "model_returned", "turns", "total_tokens", "step3_extraction",
                              "status"])
            for cid in ids:
                for version in VERSIONS:
                    vdir = cases_dir / cid / version
                    for cond in conditions:
                        print(f"{cid} {VERSIONS[version]} {cond}")
                        data, status = run_conversation(client, args.model, cond, cid, version,
                                                        vdir, out, args.dry_run)
                        print(f"  -> {status}")
                        if data and (status == "done" or status.startswith("STOPPED")):
                            tokens = sum((t.get("usage") or {}).get("total_tokens", 0)
                                         for t in data["turns"])
                            log.writerow([datetime.now().isoformat(timespec="seconds"), cid,
                                          VERSIONS[version], cond, args.model,
                                          data["turns"][-1]["model_returned"], len(data["turns"]),
                                          tokens, data.get("step3_extraction", ""), status])
                            logf.flush()
    except FatalAPIError as e:
        sys.exit(f"\nSTOPPED: {e}\nEverything answered so far is saved. Fix the problem, "
                 f"then run the same command again to continue.")
    except KeyboardInterrupt:
        sys.exit("\nInterrupted. Everything answered so far is saved; run again to continue.")

    if args.dry_run:
        print(f"\nDry run done: read the prompts in {out}/prompts_sent/ . Nothing was sent.")
    else:
        print(f"\nDone. Results in {out}/  (A = vulnerable, B = patched; the model never sees this)")


if __name__ == "__main__":
    main()
