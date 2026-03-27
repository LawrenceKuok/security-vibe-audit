#!/usr/bin/env python3

import argparse
import json
import sys
from typing import Any, Dict, Iterable, List


FACTOR_NAMES = ("severity", "likelihood", "exposure", "blast_radius", "confidence")
WEIGHTS = {
    "severity": 0.30,
    "likelihood": 0.25,
    "exposure": 0.20,
    "blast_radius": 0.15,
    "confidence": 0.10,
}


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y"}
    return bool(value)


def _clamp_score(value: int) -> int:
    return max(0, min(10, value))


def _read_payload(path: str) -> Dict[str, Any]:
    raw = sys.stdin.read() if path == "-" else open(path, "r", encoding="utf-8").read()
    return json.loads(raw)


def _factor_value(item: Dict[str, Any], name: str) -> float:
    factors = item.get("factors", {})
    value = item.get(name, factors.get(name))
    if value is None:
        raise ValueError(f"Missing factor '{name}' for category '{item.get('category', 'unknown')}'")
    value = float(value)
    if value < 0 or value > 10:
        raise ValueError(
            f"Factor '{name}' for category '{item.get('category', 'unknown')}' must be between 0 and 10"
        )
    return value


def meaning_label(score: int) -> str:
    if score == 0:
        return "Clean"
    if score <= 2:
        return "Minor weakness"
    if score <= 4:
        return "Needs cleanup"
    if score <= 6:
        return "Real risk"
    if score <= 8:
        return "High risk"
    return "Immediate problem"


def urgency_label(score: int) -> str:
    if score == 0:
        return "No material issue found"
    if score <= 2:
        return "Low priority, fix eventually"
    if score <= 4:
        return "Moderate weakness"
    if score <= 6:
        return "Meaningful risk"
    if score <= 8:
        return "High risk, fix soon"
    return "Fix now"


def priority_label(score: int) -> str:
    if score == 0:
        return "No action"
    if score <= 2:
        return "Fix eventually"
    if score <= 4:
        return "Schedule cleanup"
    if score <= 6:
        return "Prioritize"
    if score <= 8:
        return "Fix soon"
    return "Fix now"


def aggregate_label(score: int) -> str:
    if score <= 2:
        return "Demo-safe"
    if score <= 4:
        return "MVP-safe with caution"
    if score <= 6:
        return "Customer-risky"
    if score <= 8:
        return "Breach-prone"
    return "Accident waiting to happen"


def posture_grade(score: int) -> str:
    if score <= 2:
        return "A"
    if score <= 4:
        return "B"
    if score <= 6:
        return "C"
    if score <= 8:
        return "D"
    return "F"


def compute_category_score(item: Dict[str, Any]) -> Dict[str, Any]:
    factors = {name: _factor_value(item, name) for name in FACTOR_NAMES}
    base = round(sum(factors[name] * WEIGHTS[name] for name in FACTOR_NAMES))

    proven = _truthy(item.get("proven_exploit_path"))
    cross_tenant = _truthy(item.get("cross_tenant_data_access")) or _truthy(item.get("cross_tenant"))
    public_secret = _truthy(item.get("public_secret_exposure"))
    theoretical = _truthy(item.get("theoretical")) or _truthy(item.get("weak_evidence"))
    repeated = _truthy(item.get("repeated_pattern"))

    score = base
    if proven:
        score = max(score, 8)
    if cross_tenant or public_secret:
        score = max(score, 9)
    if theoretical and not repeated and not (proven or cross_tenant or public_secret):
        score = min(score, 4)

    score = _clamp_score(int(score))

    enriched = dict(item)
    enriched["factors"] = factors
    enriched["score"] = score
    enriched["meaning"] = meaning_label(score)
    enriched["urgency"] = urgency_label(score)
    enriched["priority"] = priority_label(score)
    return enriched


def _items_to_score(payload: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    items = payload.get("scores")
    if items is None:
        items = payload.get("categories")
    if items is None:
        raise ValueError("Expected a top-level 'scores' or 'categories' array")
    if not isinstance(items, list):
        raise ValueError("'scores' or 'categories' must be a list")
    return items


def compute_overall(scores: List[int]) -> Dict[str, Any]:
    if not scores:
        overall_score = 0
    else:
        average_score = sum(scores) / len(scores)
        highest_score = max(scores)
        overall_score = round((average_score * 0.70) + (highest_score * 0.30))
        if highest_score >= 9:
            overall_score = max(overall_score, 9)
        elif highest_score >= 7:
            overall_score = max(overall_score, 7)
        overall_score = _clamp_score(overall_score)

    return {
        "score": overall_score,
        "label": aggregate_label(overall_score),
        "grade": posture_grade(overall_score),
    }


def enrich_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    enriched = dict(payload)
    scored_items = [compute_category_score(item) for item in _items_to_score(payload)]
    enriched["scores"] = scored_items
    enriched["overall_security_posture"] = compute_overall([item["score"] for item in scored_items])
    return enriched


def main() -> int:
    parser = argparse.ArgumentParser(description="Normalize security vibe audit category scores.")
    parser.add_argument("path", nargs="?", default="-", help="JSON file path or '-' for stdin")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    args = parser.parse_args()

    payload = _read_payload(args.path)
    enriched = enrich_payload(payload)
    json.dump(enriched, sys.stdout, indent=2 if args.pretty else None)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
