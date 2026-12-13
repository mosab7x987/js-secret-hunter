#!/usr/bin/env python3
"""Measure detection quality on the synthetic cases in cases.py.

Stdlib only, fully offline, no secret values are printed (case ids,
types and confidence tiers only). A case is detected when the analyzer
reports at least one finding for its snippet; ground truth is defined
in cases.py. Metrics: TP/FP/FN/TN, precision, recall, F1 and accuracy,
overall and per category, plus the confidence-tier breakdown of true
and false positives (a false positive at ``needs-review`` costs a
glance; one at ``confirmed`` costs trust).

Usage:
    python3 benchmarks/run_benchmarks.py [--json FILE] [--markdown]
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cases import CASES, Case  # noqa: E402
from jshunter import __version__  # noqa: E402
from jshunter.analyzer import analyze_text  # noqa: E402


def evaluate_case(case: Case) -> dict:
    findings = analyze_text(case.text, source=f"benchmark:{case.id}")
    detected = bool(findings)
    if case.expect_finding and detected:
        outcome = "TP"
    elif case.expect_finding:
        outcome = "FN"
    elif detected:
        outcome = "FP"
    else:
        outcome = "TN"
    return {
        "id": case.id,
        "category": case.category,
        "expected": case.expect_finding,
        "detected": detected,
        "outcome": outcome,
        "types": [f["type"] for f in findings],
        "tiers": [f["confidence_tier"] for f in findings],
        "severities": [f["severity"] for f in findings],
        "type_match": (case.expect_type in
                       [f["type"] for f in findings]
                       if case.expect_type else None),
        "note": case.note,
    }


def _metrics(counts: Counter) -> dict:
    tp, fp, fn, tn = (counts[name] for name in ("TP", "FP", "FN", "TN"))
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    total = tp + fp + fn + tn
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": total,
        "precision": precision, "recall": recall, "f1": f1,
        "accuracy": (tp + tn) / total if total else None,
    }


def evaluate(cases: list[Case] | None = None) -> dict:
    results = [evaluate_case(case) for case in (cases or CASES)]
    overall = _metrics(Counter(r["outcome"] for r in results))
    categories = {}
    for category in sorted({r["category"] for r in results}):
        subset = [r for r in results if r["category"] == category]
        categories[category] = _metrics(
            Counter(r["outcome"] for r in subset))
    tier_breakdown = {}
    for outcome in ("TP", "FP"):
        tiers = Counter()
        for result in results:
            if result["outcome"] == outcome:
                # Strongest tier reported for the case.
                for tier in ("confirmed", "likely", "needs-review"):
                    if tier in result["tiers"]:
                        tiers[tier] += 1
                        break
        tier_breakdown[outcome] = dict(tiers)
    # What precision/recall look like if a consumer only acts on
    # findings at or above a tier (needs-review = glance-only).
    tier_thresholds = {}
    for label, accepted in (("confirmed-only", {"confirmed"}),
                            ("confirmed+likely",
                             {"confirmed", "likely"})):
        counts = Counter()
        for r in results:
            detected = bool(accepted & set(r["tiers"]))
            counts[("TP" if detected else "FN") if r["expected"]
                   else ("FP" if detected else "TN")] += 1
        tier_thresholds[label] = _metrics(counts)
    type_checked = [r for r in results if r["type_match"] is not None]
    return {
        "tool_version": __version__,
        "cases": len(results),
        "overall": overall,
        "categories": categories,
        "tier_breakdown": tier_breakdown,
        "tier_thresholds": tier_thresholds,
        "type_match": {
            "checked": len(type_checked),
            "matched": sum(1 for r in type_checked if r["type_match"]),
        },
        "false_positives": [r["id"] for r in results
                            if r["outcome"] == "FP"],
        "false_negatives": [r["id"] for r in results
                            if r["outcome"] == "FN"],
        "results": results,
    }


def _fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def markdown_tables(report: dict) -> str:
    overall = report["overall"]
    lines = [
        f"TP={overall['tp']} FP={overall['fp']} FN={overall['fn']} "
        f"TN={overall['tn']} (total {report['cases']} cases, "
        f"tool v{report['tool_version']})",
        "",
        "| Scope | TP | FP | FN | TN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    rows = [("overall", overall)] + sorted(report["categories"].items())
    for name, m in rows:
        lines.append(
            f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} "
            f"| {_fmt(m['precision'])} | {_fmt(m['recall'])} "
            f"| {_fmt(m['f1'])} |")
    lines += ["", "| Acting on | TP | FP | FN | TN | Precision | "
              "Recall |", "|---|---:|---:|---:|---:|---:|---:|"]
    for label, m in report["tier_thresholds"].items():
        lines.append(
            f"| {label} | {m['tp']} | {m['fp']} | {m['fn']} "
            f"| {m['tn']} | {_fmt(m['precision'])} "
            f"| {_fmt(m['recall'])} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", metavar="FILE",
                        help="write the full report as JSON")
    parser.add_argument("--markdown", action="store_true",
                        help="print Markdown tables (for BENCHMARKS.md)")
    args = parser.parse_args(argv)
    report = evaluate()
    if args.json:
        Path(args.json).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"JSON report written to {args.json}")
    if args.markdown:
        print(markdown_tables(report))
    else:
        overall = report["overall"]
        print(f"js-secret-hunter v{report['tool_version']} benchmark: "
              f"{report['cases']} synthetic cases")
        print(f"TP={overall['tp']} FP={overall['fp']} "
              f"FN={overall['fn']} TN={overall['tn']}")
        print(f"precision={_fmt(overall['precision'])} "
              f"recall={_fmt(overall['recall'])} "
              f"F1={_fmt(overall['f1'])} "
              f"accuracy={_fmt(overall['accuracy'])}")
        for name, m in sorted(report["categories"].items()):
            print(f"  {name:20} TP={m['tp']} FP={m['fp']} FN={m['fn']} "
                  f"TN={m['tn']} precision={_fmt(m['precision'])} "
                  f"recall={_fmt(m['recall'])}")
        print(f"tier breakdown: {report['tier_breakdown']}")
        for label, m in report["tier_thresholds"].items():
            print(f"  acting on {label}: TP={m['tp']} FP={m['fp']} "
                  f"FN={m['fn']} TN={m['tn']} "
                  f"precision={_fmt(m['precision'])} "
                  f"recall={_fmt(m['recall'])}")
        print(f"type match: {report['type_match']['matched']}/"
              f"{report['type_match']['checked']} expected types found")
        print("false positives: "
              + (", ".join(report["false_positives"]) or "none"))
        print("false negatives: "
              + (", ".join(report["false_negatives"]) or "none"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
