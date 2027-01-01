#!/usr/bin/env python3
"""Independent rule quality evaluation for NaaB Gate.

Evaluates rules/registry/rules.json against the INDEPENDENT corpora:
  - tests/corpus/malicious.json
  - tests/corpus/benign.json

Computes mathematically exact metrics (TP, TN, FP, FN, Precision, Recall,
FPR, FNR, Detection Coverage, and Average Match Cost in microseconds) for
the full core ruleset and per individual rule.

Outputs:
  - evaluation-report.json
  - evaluation-report.csv
  - evaluation-report.md

NOTE: Metrics reflect the finite evaluation dataset (documented dataset_version)
and must NOT be quoted as universal real-world detection guarantees.

Usage:
  python scripts/evaluate_rules.py [--output-dir DIR] [--fail-on-fp]
"""
import argparse
import csv
import json
import pathlib
import re
import sys
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build as build_mod  # noqa: E402  (effective_pattern: shipped form)

# False negatives that are known, documented signature gaps. Any FN whose
# ID is not listed here fails the run: a NEW gap must never hide behind the
# "documented" label. (MAL-059 pipe command injection was closed by NG-030.)
KNOWN_FN_IDS = frozenset()
REGISTRY = ROOT / "rules" / "registry" / "rules.json"
MALICIOUS = ROOT / "tests" / "corpus" / "malicious.json"
BENIGN = ROOT / "tests" / "corpus" / "benign.json"
COOKIE_MALICIOUS = ROOT / "tests" / "corpus" / "cookie-malicious.json"
COOKIE_BENIGN = ROOT / "tests" / "corpus" / "cookie-benign.json"


def _expand(path):
    return path.replace("{{LONG_8200}}", "A" * 8200)


def _extract_target(case, rule):
    path = _expand(case["path"])
    headers = {k.lower(): v for k, v in case.get("headers", {}).items()}
    target = rule["target"]
    if target == "QUERY_STRING":
        return path.split("?", 1)[1] if "?" in path else ""
    if target == "REQUEST_URI":
        # Apache %{REQUEST_URI} / Nginx $uri: decoded, normalized, path only
        # (no query string). Percent-decode once to approximate both.
        decoded = urllib.parse.unquote(path.split("?", 1)[0])
        if rule.get("apache_match") == "rule_pattern":
            return decoded.lstrip("/")
        return decoded
    if target == "THE_REQUEST":
        # Apache %{THE_REQUEST} is the raw request line; Nginx $request_uri
        # is the raw target. Patterns are anchored to tolerate both.
        return f"{case.get('method', 'GET')} {path} HTTP/1.1"
    if target == "REQUEST_METHOD":
        return case.get("method", "GET")
    if target == "HTTP_COOKIE":
        return headers.get("cookie", "")
    if target == "HTTP_USER_AGENT":
        return headers.get("user-agent", "")
    if target == "HTTP_REFERER":
        return headers.get("referer", "")
    raise ValueError(f"unknown rule target {target!r} (rule {rule.get('id')})")


def _safe_div(num, den):
    return round(num / den, 4) if den else None


def _load_json(path):
    def reject(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"{path}: duplicate JSON key {key!r}")
            obj[key] = value
        return obj
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=reject)


def _evaluate_optional_cookie(reg):
    rules=[r for r in reg["rules"] if r["module"]=="cookie"]
    compiled=[(r,re.compile(build_mod.effective_pattern(r),re.IGNORECASE|re.ASCII)) for r in rules]
    tp=tn=fp=fn=0; fp_ids=[]; fn_ids=[]
    for path in (COOKIE_MALICIOUS,COOKIE_BENIGN):
        ds=_load_json(path)
        for case in ds["cases"]:
            matched=[r["id"] for r,rx in compiled if rx.search(_extract_target(case,r))]
            if case["expected_detect"] and matched: tp+=1
            elif case["expected_detect"]: fn+=1; fn_ids.append(case["id"])
            elif matched: fp+=1; fp_ids.append(case["id"])
            else: tn+=1
    return {"rules_evaluated":len(rules),"tp":tp,"tn":tn,"fp":fp,"fn":fn,
            "precision":_safe_div(tp,tp+fp),"recall":_safe_div(tp,tp+fn),
            "fpr":_safe_div(fp,fp+tn),"fp_ids":fp_ids,"fn_ids":fn_ids}


def evaluate(registry_path=REGISTRY, mal_path=MALICIOUS, ben_path=BENIGN):
    reg = _load_json(registry_path)
    mal_ds = _load_json(mal_path)
    ben_ds = _load_json(ben_path)
    for name, ds in (("malicious", mal_ds), ("benign", ben_ds)):
        if not isinstance(ds, dict) or not isinstance(ds.get("cases"), list) \
                or not ds["cases"]:
            raise ValueError(
                f"{name} corpus must contain a non-empty 'cases' array; "
                "an empty corpus would pass vacuously")
        if not ds.get("dataset_version"):
            raise ValueError(f"{name} corpus missing 'dataset_version'")

    core_rules = [r for r in reg["rules"] if r["module"] == "core" and r["default_enabled"]]
    compiled = [(r, re.compile(build_mod.effective_pattern(r), re.IGNORECASE | re.ASCII)) for r in core_rules]

    tp = tn = fp = fn = 0
    fp_examples = []
    fn_examples = []
    tp_examples = []
    per_rule = {
        r["id"]: {
            "id": r["id"],
            "name": r["name"],
            "severity": r["severity"],
            "confidence": r["confidence"],
            "category": r["category"],
            "tp": 0,
            "fp": 0,
            "total_match_us": 0.0,
            "evaluations": 0,
            "fp_ids": [],
        }
        for r in core_rules
    }

    seen_ids = set()  # across BOTH corpora: IDs must be globally unique
    for ds_name, ds in (("malicious", mal_ds), ("benign", ben_ds)):
        for case in ds["cases"]:
            if not isinstance(case, dict):
                raise ValueError(f"{ds_name} case is not an object: {case!r}")
            if not isinstance(case.get("expected_detect"), bool):
                raise ValueError(
                    f"{ds_name} case {case.get('id')!r} missing explicit boolean 'expected_detect'")
            if not case.get("id") or case["id"] in seen_ids:
                raise ValueError(f"{ds_name} case has missing/duplicate id {case.get('id')!r}")
            seen_ids.add(case["id"])
            if not isinstance(case.get("path"), str) or not isinstance(case.get("method", "GET"), str):
                raise ValueError(f"{ds_name} case {case['id']!r} missing string 'path'/'method'")
            headers = case.get("headers", {})
            if not isinstance(headers, dict) or not all(
                    isinstance(k, str) and isinstance(v, str)
                    for k, v in headers.items()):
                raise ValueError(f"{ds_name} case {case['id']!r} 'headers' must be a string map")

    for case in mal_ds["cases"]:
        expected = case["expected_detect"]
        matched_rules = []
        for rule, rx in compiled:
            val = _extract_target(case, rule)
            t0 = time.perf_counter()
            hit = bool(rx.search(val))
            dt_us = (time.perf_counter() - t0) * 1_000_000.0
            rec = per_rule[rule["id"]]
            rec["total_match_us"] += dt_us
            rec["evaluations"] += 1
            if hit:
                if expected:
                    rec["tp"] += 1
                else:
                    rec["fp"] += 1
                    rec["fp_ids"].append(case["id"])
                matched_rules.append(rule["id"])
        if expected and matched_rules:
            tp += 1
            tp_examples.append({"id": case["id"], "rule_ids": matched_rules})
        elif expected and not matched_rules:
            fn += 1
            fn_examples.append({
                "id": case["id"],
                "category": case.get("category"),
                "path": case["path"],
                "notes": case.get("notes", ""),
            })
        elif not expected and matched_rules:
            fp += 1
            fp_examples.append({
                "id": case["id"],
                "app": case.get("app"),
                "path": case["path"],
                "rule_ids": matched_rules,
            })
        else:
            tn += 1

    for case in ben_ds["cases"]:
        expected = case["expected_detect"]
        matched_rules = []
        for rule, rx in compiled:
            val = _extract_target(case, rule)
            t0 = time.perf_counter()
            hit = bool(rx.search(val))
            dt_us = (time.perf_counter() - t0) * 1_000_000.0
            rec = per_rule[rule["id"]]
            rec["total_match_us"] += dt_us
            rec["evaluations"] += 1
            if hit:
                if expected:
                    rec["tp"] += 1
                else:
                    rec["fp"] += 1
                    rec["fp_ids"].append(case["id"])
                matched_rules.append(rule["id"])
        if expected and matched_rules:
            tp += 1
            tp_examples.append({"id": case["id"], "rule_ids": matched_rules})
        elif expected and not matched_rules:
            fn += 1
            fn_examples.append({
                "id": case["id"],
                "category": case.get("category"),
                "path": case["path"],
                "notes": case.get("notes", ""),
            })
        elif not expected and matched_rules:
            fp += 1
            fp_examples.append({
                "id": case["id"],
                "app": case.get("app"),
                "path": case["path"],
                "rule_ids": matched_rules,
            })
        else:
            tn += 1

    rule_rows = []
    for r in core_rules:
        rec = per_rule[r["id"]]
        avg_us = round(rec["total_match_us"] / rec["evaluations"], 2) if rec["evaluations"] else 0.0
        rule_rows.append({
            "id": rec["id"],
            "name": rec["name"],
            "severity": rec["severity"],
            "confidence": rec["confidence"],
            "category": rec["category"],
            "tp": rec["tp"],
            "fp": rec["fp"],
            "avg_match_us": avg_us,
            "fp_ids": rec["fp_ids"],
        })

    summary = {
        "registry_version": reg["registry_version"],
        "malicious_dataset_version": mal_ds["dataset_version"],
        "benign_dataset_version": ben_ds["dataset_version"],
        "malicious_cases": len(mal_ds["cases"]),
        "benign_cases": len(ben_ds["cases"]),
        "core_rules_evaluated": len(core_rules),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": _safe_div(tp, tp + fp),
        "recall": _safe_div(tp, tp + fn),
        "fpr": _safe_div(fp, fp + tn),
        "fnr": _safe_div(fn, fn + tp),
        "detection_coverage": _safe_div(tp, tp + fn),
        "tp_examples": tp_examples,
        "fp_examples": fp_examples,
        "fn_examples": fn_examples,
        "rules": rule_rows,
        "optional_cookie": _evaluate_optional_cookie(reg),
        "unknown_fn_ids": sorted(e["id"] for e in fn_examples if e["id"] not in KNOWN_FN_IDS),
        "methodology_note": (
            "Per-rule TP/FP are non-exclusive attributions (one case can credit "
            "several rules) and do not sum to the aggregate. "
            "Independent Python re evaluation over finite synthetic corpora. "
            "Server-specific normalization (Apache/Nginx) is tested separately "
            "in tests/integration/. Do not generalize these numbers to unseen "
            "production traffic."
        ),
    }
    return summary


def write_reports(report, out_dir):
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "evaluation-report.json"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    csv_path = out_dir / "evaluation-report.csv"
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "name", "severity", "confidence", "category", "tp", "fp", "avg_match_us", "fp_ids"])
        for row in report["rules"]:
            w.writerow([
                row["id"], row["name"], row["severity"], row["confidence"],
                row["category"], row["tp"], row["fp"], row["avg_match_us"],
                ";".join(row["fp_ids"]),
            ])

    md_lines = [
        "# NaaB Gate — Independent Rule Quality Evaluation",
        "",
        f"- Registry version: `{report['registry_version']}`",
        f"- Malicious corpus: `v{report['malicious_dataset_version']}` ({report['malicious_cases']} cases)",
        f"- Benign corpus: `v{report['benign_dataset_version']}` ({report['benign_cases']} cases)",
        f"- Core rules evaluated: **{report['core_rules_evaluated']}**",
        "",
        "## Aggregate Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| True Positives (TP) | {report['tp']} |",
        f"| True Negatives (TN) | {report['tn']} |",
        f"| False Positives (FP) | {report['fp']} |",
        f"| False Negatives (FN) | {report['fn']} |",
        f"| Precision | {report['precision']} |",
        f"| Recall / Detection Coverage | {report['recall']} |",
        f"| False Positive Rate (FPR) | {report['fpr']} |",
        f"| False Negative Rate (FNR) | {report['fnr']} |",
        "",
        "## Per-Rule Breakdown",
        "",
        "| ID | Severity/Conf | Category | TP | FP | Avg match (us) |",
        "|---|---|---|---|---|---|",
    ]
    for row in report["rules"]:
        md_lines.append(
            f"| {row['id']} | {row['severity']}/{row['confidence']} | {row['category']} "
            f"| {row['tp']} | {row['fp']} | {row['avg_match_us']} |")
    if report["fn_examples"]:
        md_lines += ["", "## False Negatives", ""]
        for ex in report["fn_examples"]:
            md_lines.append(f"- `{ex['id']}` ({ex['category']}): `{ex['path']}` — {ex['notes']}")
    if report["fp_examples"]:
        md_lines += ["", "## False Positives", ""]
        for ex in report["fp_examples"]:
            md_lines.append(
                f"- `{ex['id']}` ({ex['app']}, rules={','.join(ex.get('rule_ids', []))}): `{ex['path']}`")
    oc=report.get("optional_cookie",{})
    md_lines += ["", "## Optional limited cookie module (separate from core)", "",
                 f"- Rules evaluated: **{oc.get('rules_evaluated',0)}** (NG-104..106, off by default)",
                 f"- TP={oc.get('tp')} TN={oc.get('tn')} FP={oc.get('fp')} FN={oc.get('fn')} precision={oc.get('precision')} recall={oc.get('recall')} fpr={oc.get('fpr')}"]
    md_lines += ["", f"> {report['methodology_note']}", ""]

    md_path = out_dir / "evaluation-report.md"
    md_path.write_text("\n".join(md_lines), encoding="utf-8", newline="\n")
    return json_path, csv_path, md_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate NaaB Gate rules on independent corpora", allow_abbrev=False)
    parser.add_argument("--output-dir", default=None, help="write JSON/CSV/MD reports to this directory")
    parser.add_argument("--fail-on-fp", action="store_true", help="exit 1 if any benign case is falsely matched")
    args = parser.parse_args(argv)

    try:
        report = evaluate()
    except (OSError, ValueError, KeyError) as exc:
        print(f"FAIL: evaluation input invalid: {exc}", file=sys.stderr)
        return 1
    print(
        f"Eval: TP={report['tp']} TN={report['tn']} FP={report['fp']} FN={report['fn']} "
        f"precision={report['precision']} recall={report['recall']} fpr={report['fpr']}")
    oc=report["optional_cookie"]
    print(f"Optional cookie: TP={oc['tp']} TN={oc['tn']} FP={oc['fp']} FN={oc['fn']} precision={oc['precision']} recall={oc['recall']} fpr={oc['fpr']}")
    if report["fn_examples"]:
        print("FN gaps:", ", ".join(e["id"] for e in report["fn_examples"]),
              "(known:", ", ".join(sorted(KNOWN_FN_IDS)) or "none", ")")
    if args.output_dir:
        paths = write_reports(report, args.output_dir)
        print("Wrote:", ", ".join(str(p) for p in paths))
    if report["unknown_fn_ids"]:
        print("FAIL: undocumented false negative(s):", report["unknown_fn_ids"],
              "- fix the rule or add the ID to KNOWN_FN_IDS with a documented rationale",
              file=sys.stderr)
        return 1
    if report["optional_cookie"]["fn"] > 0:
        print("FAIL: optional cookie false negative(s):", report["optional_cookie"]["fn_ids"], file=sys.stderr)
        return 1
    if args.fail_on_fp and (report["fp"] > 0 or report["optional_cookie"]["fp"] > 0):
        print("FAIL: false positive(s) detected on benign corpus:", report["fp_examples"], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
