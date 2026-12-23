#!/usr/bin/env python3
"""Enforce SDK coverage thresholds from a Jest coverage-summary.json report.

The same global floor and protected-module minimums are configured in
jest.config.js so `jest --coverage` fails directly. This script provides an
explicit, readable gate for quality.yml and fails loudly when the report is
missing or a protected module regresses.

Usage:
    python3 scripts/check-sdk-coverage.py coverage/sdk/coverage-summary.json
"""

import json
import sys

METRICS = ("statements", "branches", "functions", "lines")

# Kept in sync with coverageThreshold in jest.config.js.
GLOBAL_MINIMUMS = {
    "statements": 58,
    "branches": 44,
    "functions": 47,
    "lines": 59,
}

PROTECTED_MODULES = {
    "sdk/src/zkProofs.ts": {"statements": 29, "branches": 20, "functions": 32, "lines": 30},
    "sdk/src/credentialClient.ts": {"statements": 73, "branches": 55, "functions": 66, "lines": 75},
    "sdk/src/didClient.ts": {"statements": 76, "branches": 53, "functions": 72, "lines": 76},
    "sdk/src/compliance.ts": {"statements": 37, "branches": 35, "functions": 39, "lines": 38},
    "sdk/src/errors.ts": {"statements": 82, "branches": 58, "functions": 76, "lines": 82},
    "sdk/src/retry.ts": {"statements": 96, "branches": 85, "functions": 88, "lines": 96},
    "sdk/src/cacheBackend.ts": {"statements": 9, "branches": 15, "functions": 6, "lines": 9},
}


def metric_value(entry, metric):
    value = entry.get(metric, {})
    if isinstance(value, dict):
        value = value.get("pct", 0)
    return float(value)


def main():
    summary_path = sys.argv[1] if len(sys.argv) > 1 else "coverage/coverage-summary.json"
    try:
        with open(summary_path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        print(f"::error::Coverage summary not found at {summary_path} — failing coverage gate")
        return 1

    failures = []
    total = data.get("total", {})
    print("SDK global coverage:")
    for metric in METRICS:
        actual = metric_value(total, metric)
        minimum = GLOBAL_MINIMUMS[metric]
        status = "ok" if actual >= minimum else "FAIL"
        print(f"  {metric:10s} {actual:6.2f}% (minimum {minimum}%) [{status}]")
        if actual < minimum:
            failures.append(f"global {metric} {actual:.2f}% < {minimum}%")

    print("Protected module coverage:")
    for module, minimums in PROTECTED_MODULES.items():
        matches = [entry for path, entry in data.items() if path.endswith("/" + module) or path == module]
        if not matches:
            print(f"  {module}: MISSING from coverage report")
            failures.append(f"{module} missing from coverage report")
            continue
        entry = matches[0]
        for metric in METRICS:
            actual = metric_value(entry, metric)
            minimum = minimums[metric]
            status = "ok" if actual >= minimum else "FAIL"
            print(f"  {module} {metric:10s} {actual:6.2f}% (minimum {minimum}%) [{status}]")
            if actual < minimum:
                failures.append(f"{module} {metric} {actual:.2f}% < {minimum}%")

    if failures:
        for failure in failures:
            print(f"::error::SDK coverage below threshold: {failure}")
        return 1
    print("All SDK global and protected-module coverage thresholds passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
