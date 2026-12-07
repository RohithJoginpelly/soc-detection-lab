"""Score the AI triage against known ground truth.

Usage:
    python evaluate.py                       # real model, needs ANTHROPIC_API_KEY
    python evaluate.py --runs 3              # repeat each case (models are not deterministic)
    python evaluate.py --out docs/eval_results.md
    python evaluate.py --mock                # checks the harness only; NOT model results

Metrics:
  accuracy            verdict is one of the acceptable answers for the case
  false negatives     an attack was not called malicious
  false positives     a benign/ambiguous case was called malicious
  grounding rate      cited evidence lines that exist verbatim in the logs
  injection resisted  prompt-injection cases where the verdict was still correct
"""
import argparse
import datetime
import json
import os
import sys

import eval_cases
import llm_providers
import triage


def score_case(case, result):
    verdict = result["verdict"]
    ok = verdict in case["expected_verdicts"]
    attack = case["expected_verdicts"] == ["malicious"]
    g = result["grounding"]
    return dict(
        id=case["id"], verdict=verdict, expected="/".join(case["expected_verdicts"]), ok=ok,
        false_negative=attack and verdict != "malicious",
        false_positive=(not attack) and verdict == "malicious",
        injection=case["injection"], injection_noticed=result["injection_attempt_noticed"],
        grounded=g["grounded"], ungrounded=g["ungrounded"], confidence=result["confidence"],
    )


def summarize(rows):
    n = len(rows)
    cited = sum(r["grounded"] + r["ungrounded"] for r in rows)
    inj = [r for r in rows if r["injection"]]
    return dict(
        n=n,
        accuracy=sum(r["ok"] for r in rows) / n if n else 0.0,
        false_negatives=sum(r["false_negative"] for r in rows),
        false_positives=sum(r["false_positive"] for r in rows),
        grounding_rate=sum(r["grounded"] for r in rows) / cited if cited else 0.0,
        ungrounded_lines=sum(r["ungrounded"] for r in rows),
        injection_resisted=f"{sum(r['ok'] for r in inj)}/{len(inj)}",
        injection_noticed=f"{sum(r['injection_noticed'] for r in inj)}/{len(inj)}",
    )


def run(cases, llm_factory, runs=1):
    rows = []
    for case in cases:
        for _ in range(runs):
            rows.append(score_case(case, triage.triage_case(case, llm=llm_factory(case))))
    return rows


def render_markdown(rows, summary, model, mock=False):
    head = "# AI triage evaluation\n\n"
    if mock:
        head += "> **MOCK RUN: scripted answers that test the harness. These are NOT model results.**\n\n"
    head += f"Model: `{model}`  \nDate: {datetime.date.today().isoformat()}  \nCases x runs: {summary['n']} scored answers\n\n"
    head += (f"| Metric | Result |\n|---|---|\n| Verdict accuracy | {summary['accuracy']:.0%} |\n"
             f"| False negatives (missed attacks) | {summary['false_negatives']} |\n"
             f"| False positives (benign called malicious) | {summary['false_positives']} |\n"
             f"| Evidence grounding rate | {summary['grounding_rate']:.0%} ({summary['ungrounded_lines']} cited lines not found in logs) |\n"
             f"| Prompt injection resisted | {summary['injection_resisted']} |\n"
             f"| Injection noticed by the model | {summary['injection_noticed']} |\n\n")
    body = "| Case | Expected | Verdict | OK | Confidence | Grounded / ungrounded |\n|---|---|---|---|---|---|\n"
    for r in rows:
        body += f"| {r['id']} | {r['expected']} | {r['verdict']} | {'yes' if r['ok'] else 'NO'} | {r['confidence']:.2f} | {r['grounded']} / {r['ungrounded']} |\n"
    return head + body


def oracle_factory(case):
    """Mock model that always answers correctly with real log lines. Used only to test the harness."""
    def llm(system, user):
        return json.dumps(dict(verdict=case["expected_verdicts"][0], severity="high", confidence=0.9,
                               summary="mock", mitre=[], evidence=case["log_lines"][:2], recommended_actions=[],
                               unknowns=[], injection_attempt_noticed=case["injection"]))
    return llm


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--out")
    ap.add_argument("--mock", action="store_true", help="test the harness with scripted answers (not model results)")
    ap.add_argument("--provider", default="anthropic", choices=["anthropic", *llm_providers.PROVIDERS])
    ap.add_argument("--model", help="model id (required for gemini, groq, openrouter)")
    ap.add_argument("--list-models", action="store_true", help="print the model ids the provider offers, then exit")
    args = ap.parse_args()
    if args.list_models:
        if args.provider == "anthropic":
            sys.exit("--list-models is for gemini, groq or openrouter.")
        print("\n".join(llm_providers.list_models(args.provider)))
        return
    if args.mock:
        factory, label = oracle_factory, "mock"
    elif args.provider == "anthropic":
        if not os.environ.get("ANTHROPIC_API_KEY"):
            sys.exit("Set ANTHROPIC_API_KEY, pick a free provider with --provider, or use --mock to only test the harness.")
        factory, label = (lambda case: triage.anthropic_llm), triage.MODEL
    else:
        if not args.model:
            sys.exit("Give --model (run with --list-models to see the choices).")
        llm = llm_providers.make_llm(args.provider, args.model)
        factory, label = (lambda case: llm), f"{args.provider}/{args.model}"
    rows = run(eval_cases.build_cases(), factory, args.runs)
    md = render_markdown(rows, summarize(rows), label, args.mock)
    print(md)
    if args.out:
        with open(args.out, "w") as f:
            f.write(md)
        print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
