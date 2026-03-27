#!/usr/bin/env python3

import argparse
import json
import os
import sys
from typing import Any, Dict, Iterable, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from score_vibe_audit import enrich_payload


def _read_payload(path: str) -> Dict[str, Any]:
    raw = sys.stdin.read() if path == "-" else open(path, "r", encoding="utf-8").read()
    return json.loads(raw)


def _escape_cell(value: Any) -> str:
    text = str(value).replace("\n", " ").strip()
    return text.replace("|", "\\|")


def _join_values(values: Iterable[Any]) -> str:
    items = [str(value) for value in values if value]
    return ", ".join(items)


def _yes_no(value: Any) -> str:
    return "yes" if bool(value) else "no"


def _evidence_summary(item: Dict[str, Any]) -> str:
    evidence = item.get("evidence") or []
    snippets: List[str] = []
    for entry in evidence[:2]:
        if isinstance(entry, dict):
            target = entry.get("file") or entry.get("route") or entry.get("location")
            reason = entry.get("reason") or entry.get("summary") or entry.get("note")
            if target and reason:
                snippets.append(f"{target}: {reason}")
            elif target:
                snippets.append(str(target))
            elif reason:
                snippets.append(str(reason))
        else:
            snippets.append(str(entry))
    if snippets:
        return "; ".join(snippets)
    return str(item.get("summary") or "No concrete evidence recorded")


def _render_executive_summary(app_summary: Dict[str, Any]) -> List[str]:
    app_type = app_summary.get("type", "application")
    stack = _join_values(app_summary.get("stack", [])) or "unknown stack"
    maturity = app_summary.get("security_maturity", "unclear maturity")
    auth_model = app_summary.get("auth_model")
    biggest = app_summary.get("biggest_problems", [])

    sentence = f"This appears to be a {app_type} built with {stack}. Security posture looks {maturity}."
    if auth_model:
        sentence += f" Auth model: {auth_model}."
    if biggest:
        sentence += f" Biggest problems: {_join_values(biggest[:3])}."
    return ["## Executive summary", sentence, ""]


def _render_scorecard(scores: List[Dict[str, Any]]) -> List[str]:
    lines = [
        "## 10-category scorecard",
        "| Category | Score | Meaning | Evidence | Priority |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in scores:
        lines.append(
            "| {category} | {score} | {meaning} | {evidence} | {priority} |".format(
                category=_escape_cell(item.get("category", "Unknown")),
                score=item.get("score", 0),
                meaning=_escape_cell(item.get("summary") or item.get("meaning") or item.get("urgency", "")),
                evidence=_escape_cell(_evidence_summary(item)),
                priority=_escape_cell(item.get("priority", "")),
            )
        )
    lines.append("")
    return lines


def _render_top_risks(payload: Dict[str, Any]) -> List[str]:
    top_risks = payload.get("top_risks") or []
    lines = ["## Top 5 risks"]
    if not top_risks:
        for item in sorted(payload.get("scores", []), key=lambda entry: entry.get("score", 0), reverse=True)[:5]:
            lines.append(f"1. {item.get('category', 'Unknown')}: {item.get('summary', _evidence_summary(item))}")
    else:
        for risk in top_risks[:5]:
            if isinstance(risk, dict):
                title = risk.get("title", "Untitled risk")
                why = risk.get("why_it_matters")
                lines.append(f"1. {title}" + (f" — {why}" if why else ""))
            else:
                lines.append(f"1. {risk}")
    lines.append("")
    return lines


def _render_findings(payload: Dict[str, Any]) -> List[str]:
    findings = payload.get("findings") or []
    lines = ["## Findings"]
    if not findings:
        lines.extend(["No concrete findings were supplied.", ""])
        return lines

    for finding in findings:
        title = finding.get("title", "Untitled finding")
        lines.append(f"### {title}")
        lines.append(f"Severity: {finding.get('severity', 'Unknown')}")
        lines.append(f"Category: {finding.get('category', 'Unknown')}")
        if "confidence" in finding:
            lines.append(f"Confidence: {finding.get('confidence')}")
        affected = _join_values(finding.get("affected_files", []))
        routes = _join_values(finding.get("affected_routes", []))
        if affected:
            lines.append(f"Affected files: {affected}")
        if routes:
            lines.append(f"Affected routes: {routes}")
        if finding.get("why_it_matters"):
            lines.append(f"Why it matters: {finding['why_it_matters']}")
        if finding.get("exploit_scenario"):
            lines.append(f"Exploit scenario: {finding['exploit_scenario']}")
        if finding.get("fix"):
            lines.append(f"Fix: {finding['fix']}")
        lines.append("")
    return lines


def _render_fix_plan(payload: Dict[str, Any]) -> List[str]:
    plan = payload.get("fix_plan") or {}
    lines = ["## Remediation plan"]
    sections = (
        ("Fix today", plan.get("today", [])),
        ("Fix this week", plan.get("this_week", [])),
        ("Fix this month", plan.get("this_month", [])),
    )
    for title, items in sections:
        lines.append(f"### {title}")
        if items:
            lines.extend(f"- {item}" for item in items)
        else:
            lines.append("- No items provided")
    lines.append("")
    return lines


def _render_how_bad(payload: Dict[str, Any]) -> List[str]:
    translation = payload.get("founder_translation") or {}
    paragraph = translation.get("how_bad_is_this_really")
    if not paragraph:
        overall = payload.get("overall_security_posture", {})
        paragraph = (
            f"This app currently looks {overall.get('label', 'unclear').lower()} "
            f"with an overall grade of {overall.get('grade', '?')}."
        )
    return ["## How bad is this really?", paragraph, ""]


def _render_optional_sections(payload: Dict[str, Any]) -> List[str]:
    lines: List[str] = []
    translation = payload.get("founder_translation") or {}
    public_risk = payload.get("public_embarrassment_risk") or []

    if any(key in translation for key in ("looks_secure", "actually_secure", "secure_enough_for_demos", "secure_enough_for_paid_users")):
        lines.append("## Founder lie detector")
        if translation.get("looks_secure"):
            lines.append(f"Looks secure: {translation['looks_secure']}")
        if translation.get("actually_secure"):
            lines.append(f"Actually secure: {translation['actually_secure']}")
        if "secure_enough_for_demos" in translation:
            lines.append(f"Secure enough for demos: {_yes_no(translation['secure_enough_for_demos'])}")
        if "secure_enough_for_paid_users" in translation:
            lines.append(f"Secure enough for paid users: {_yes_no(translation['secure_enough_for_paid_users'])}")
        lines.append("")

    fastest = payload.get("fastest_risk_reduction") or []
    if fastest:
        lines.append("## Fastest risk reduction")
        lines.extend(f"- {item}" for item in fastest)
        lines.append("")

    if public_risk:
        lines.append("## Public embarrassment risk")
        lines.extend(f"- {item}" for item in public_risk)
        lines.append("")

    return lines


def render_report(payload: Dict[str, Any]) -> str:
    payload = enrich_payload(payload)
    overall = payload.get("overall_security_posture", {})
    lines: List[str] = [
        f"# Security vibe audit",
        "",
        f"Overall security posture: {overall.get('grade', '?')} ({overall.get('label', 'Unknown')}, score {overall.get('score', 0)}/10)",
        "",
    ]
    lines.extend(_render_executive_summary(payload.get("app_summary") or {}))
    lines.extend(_render_scorecard(payload.get("scores") or []))
    lines.extend(_render_top_risks(payload))
    lines.extend(_render_findings(payload))
    lines.extend(_render_fix_plan(payload))
    lines.extend(_render_how_bad(payload))
    lines.extend(_render_optional_sections(payload))
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Render a founder-readable security vibe audit report.")
    parser.add_argument("path", nargs="?", default="-", help="JSON file path or '-' for stdin")
    args = parser.parse_args()

    payload = _read_payload(args.path)
    sys.stdout.write(render_report(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
