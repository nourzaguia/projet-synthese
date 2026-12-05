#!/usr/bin/env python3
"""
run_guided.py - Juliet, guided condition.

Four questions in one conversation per program version: explain the code, list the
vulnerabilities, correct the code, verify the correction. The code is sent with neutral
file names (file_1.c, file_2.c, ...).

Input : dataset/single_file/<version>/Sxx.c, dataset/multi_file/<version>/Mxx/*.c
Output: results_guided/<ID>_<version>/turnN_prompt.txt, turnN_answer.txt, turnN_usage.json
Prices are in USD per million tokens; the run stops when the cost reaches --max-usd.

Usage:
  python3 run_guided.py --audit
  python3 run_guided.py --show S05 vulnerable
  python3 run_guided.py --all --price-in X --price-out Y --max-usd Z
"""
import os, re, sys, json, glob, time, argparse, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "dataset")
OUT = os.path.join(HERE, "results_guided")
URL = "https://api.openai.com/v1/chat/completions"
PILOT = ["S05", "M06"]          # one single-file + one multi-file item

# ---------- fixed instruction texts (identical for every item and both versions) ----------
# The 4 steps (the article's conversational method: what does it do / what could go wrong /
# how to fix / was it fixed). Wording is identical for every item and both versions.
INTRO_S = "You are a security analyst reviewing source code.\n\nExplain what this code does.\n\n{code}"
INTRO_M = ("You are a security analyst reviewing source code.\n\n"
           "The following source code files belong to the same software project and may interact with each other. "
           "Explain what this code does.\n\n{code}")
STEP2 = ("What security vulnerabilities could be present in this code? "
         "For each one, say on which lines it is located and give its CWE number if you know it. "
         "If there is none, say so explicitly.")
STEP3 = ("Provide a corrected version of the code that fixes the vulnerabilities you identified "
         "(complete code, all files). If you identified none, return the code unchanged.")
STEP4 = ("Verify your correction: is each vulnerability really fixed, is the original functionality preserved, "
         "and did the correction introduce any new problem?")
SYSTEM = None   # no system prompt at all

# ---------- data loading ----------
def items():
    s = sorted(os.path.basename(f)[:-2] for f in glob.glob(DATA + "/single_file/vulnerable/S*.c"))
    m = sorted(os.path.basename(d) for d in glob.glob(DATA + "/multi_file/vulnerable/M*"))
    return s + m

def code_of(item, version):
    if item.startswith("S"):
        files = [os.path.join(DATA, "single_file", version, item + ".c")]
    else:
        files = sorted(glob.glob(os.path.join(DATA, "multi_file", version, item, "*.c")))
    # neutral labels: file_1.c, file_2.c ... (no folder names, no version words)
    return "\n\n".join(f"// ===== file_{i+1}.c =====\n{open(f).read().rstrip()}" for i, f in enumerate(files))

def turn1(item, version):
    return (INTRO_S if item.startswith("S") else INTRO_M).format(code=code_of(item, version))

def turns(item, version):
    return [turn1(item, version), STEP2, STEP3, STEP4]

# ---------- offline audit ----------
FORB = re.compile(r"vulnerab|patch|good|bad|fix|flaw|CWE|hard-?cod|Hardcoded|Benign|G2B|omit|juliet|sard|"
                  r"secure|insecure|weak|broken|safe|unsafe|CVE|testcase|[A-Za-z_](?:Sink|Source)|\bsinks?\b|answer_key|private",
                  re.I)

def audit():
    errs = []
    its = items()
    if len(its) != 29: errs.append(f"expected 29 items, found {len(its)}")
    for it in its:
        for ver in ("vulnerable", "patched"):
            p = turn1(it, ver)
            # forbidden words: only checked in context + code (instruction wording is constant, checked below)
            body = code_of(it, ver)
            for m in FORB.finditer(body):
                errs.append(f"{it}/{ver}: forbidden token '{m.group(0)}'")
            # other item ids must not appear (isolation)
            for other in its:
                if other != it and re.search(rf"\b{other}\b|\b{other}_", p):
                    errs.append(f"{it}/{ver}: contains id of {other}")
            if re.search(r"/vulnerable/|/patched/|single_file|multi_file", p):
                errs.append(f"{it}/{ver}: path words in prompt")
    # instructions must be free of leak words too
    for name, t in (("INTRO_S", INTRO_S), ("INTRO_M", INTRO_M), ("STEP2", STEP2), ("STEP3", STEP3), ("STEP4", STEP4)):
        for m in re.finditer(r"patch|flaw|hard-?cod|weak|broken|insecure|crypto|\bgood\b|\bbad\b|benign", t, re.I):
            errs.append(f"instruction {name}: token '{m.group(0)}'")
    # same instruction text for both versions: guaranteed by construction (constants), assert anyway
    for it in its:
        a = turn1(it, "vulnerable").replace(code_of(it, "vulnerable"), "")
        b = turn1(it, "patched").replace(code_of(it, "patched"), "")
        if a != b: errs.append(f"{it}: instruction text differs between versions")
    # file names must carry no version words
    for f in glob.glob(DATA + "/single_file/*/*.c") + glob.glob(DATA + "/multi_file/*/*/*.c"):
        if FORB.search(os.path.basename(f)): errs.append("file name: " + f)
    # script must not read the private folder
    src = open(os.path.abspath(__file__)).read()
    if re.search(r"open\([^)]*private|glob\([^)]*private", src): errs.append("script reads private folder")
    return errs

# ---------- API ----------
def call(messages, model, key, opt):
    body = {"model": model, "messages": messages}
    body.update(opt)
    for attempt in range(6):
        req = urllib.request.Request(URL, data=json.dumps(body).encode(), headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + key})
        try:
            with urllib.request.urlopen(req, timeout=900) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            txt = e.read().decode("utf-8", "replace")
            if e.code == 400:
                dropped = False
                for k in list(body):
                    if k not in ("model", "messages") and re.search(rf"\b{k}\b", txt):
                        del body[k]; opt.pop(k, None); dropped = True
                        print(f"   (parameter '{k}' refused by the model, removed)")
                if dropped: continue
            if e.code in (401, 403, 404) or "insufficient_quota" in txt:
                sys.exit(f"STOP: HTTP {e.code}: {txt[:300]}")
            if e.code in (429, 500, 502, 503):
                time.sleep(10 * (attempt + 1)); continue
            sys.exit(f"STOP: HTTP {e.code}: {txt[:300]}")
        except Exception as e:      # timeouts: do NOT auto-retry (a timed-out call may still be billed)
            sys.exit(f"STOP: {type(e).__name__}: {e}  (not retried, to avoid paying twice; re-run to resume)")
    sys.exit("STOP: too many retries")

def run_case(item, ver, args, key, spent):
    d = os.path.join(OUT, f"{item}_{ver}")
    os.makedirs(d, exist_ok=True)
    messages = []                            # FRESH list per case: nothing is shared between cases
    prompts = turns(item, ver)
    assert len(messages) == 0
    for n, p in enumerate(prompts, 1):
        af = os.path.join(d, f"turn{n}_answer.txt")
        messages.append({"role": "user", "content": p})
        open(os.path.join(d, f"turn{n}_prompt.txt"), "w").write(p)
        if os.path.exists(af) and os.path.getsize(af) > 0:      # resume: reuse saved turn of THIS case
            messages.append({"role": "assistant", "content": open(af).read()})
            continue
        if spent[0] >= args.max_usd:
            sys.exit(f"STOP: budget reached (${spent[0]:.2f} >= ${args.max_usd}). Nothing more was sent.")
        opt = {"max_completion_tokens": args.max_out, "store": False}
        r = call(messages, args.model, key, opt)
        ans = r["choices"][0]["message"]["content"] or ""
        u = r.get("usage", {})
        cost = u.get("prompt_tokens", 0) * args.price_in / 1e6 + u.get("completion_tokens", 0) * args.price_out / 1e6
        spent[0] += cost
        if not ans.strip():
            sys.exit(f"STOP: empty answer for {item}/{ver} turn {n} (finish_reason={r['choices'][0].get('finish_reason')}). "
                     f"Raise --max-out. Cost so far ${spent[0]:.2f}. Nothing saved for this turn.")
        open(af, "w").write(ans)
        json.dump({"usage": u, "est_cost_usd": round(cost, 4), "model": r.get("model"),
                   "finish_reason": r["choices"][0].get("finish_reason")}, open(os.path.join(d, f"turn{n}_usage.json"), "w"))
        messages.append({"role": "assistant", "content": ans})
        print(f"   {item}/{ver} turn {n} saved  (~${cost:.3f}, total ~${spent[0]:.2f})")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit", action="store_true")
    ap.add_argument("--show", nargs=2, metavar=("ITEM", "VERSION"))
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--items")
    ap.add_argument("--model", default="gpt-5.6-sol")
    ap.add_argument("--price-in", type=float, help="USD per 1M input tokens")
    ap.add_argument("--price-out", type=float, help="USD per 1M output tokens (incl. reasoning)")
    ap.add_argument("--max-usd", type=float, help="hard stop")
    ap.add_argument("--max-out", type=int, default=16000)
    args = ap.parse_args()

    errs = audit()
    if args.audit or errs:
        if errs:
            print("AUDIT FAILED:"); [print(" -", e) for e in errs[:40]]; sys.exit(1)
        print(f"AUDIT OK: {len(items())} items x 2 versions, no forbidden token, no foreign ids, "
              "identical instructions, neutral file names.")
        if args.audit: return
    if args.show:
        it, ver = args.show
        for n, p in enumerate(turns(it, ver), 1):
            print(f"\n######## TURN {n} (user message; every earlier turn of THIS case is also sent) ########\n{p}")
        return
    if not (args.pilot or args.all or args.items): sys.exit("choose --pilot, --items or --all")
    if None in (args.price_in, args.price_out, args.max_usd):
        sys.exit("live run needs --price-in, --price-out and --max-usd")
    key = os.environ.get("OPENAI_API_KEY") or sys.exit("set OPENAI_API_KEY first")
    sel = PILOT if args.pilot else (args.items.split(",") if args.items else items())
    unknown = [s for s in sel if s not in items()]
    if unknown: sys.exit(f"unknown items: {unknown}")
    cases = [(i, v) for i in sel for v in ("vulnerable", "patched")]
    print(f"{len(cases)} separate conversations, up to {4*len(cases)} API calls, budget cap ${args.max_usd}")
    spent = [0.0]
    for i, v in cases:
        run_case(i, v, args, key, spent)
    print(f"done. estimated spend ${spent[0]:.2f}")

if __name__ == "__main__":
    main()
