#!/usr/bin/env python3
"""Summarise benchmark runs into structured JSON and Markdown."""

import csv
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

PQC_PATTERN = re.compile(
    r"(X25519MLKEM768|X25519Kyber768|ML-?KEM-?768|MLKEM768|0x11ec|\b4588\b)",
    re.IGNORECASE,
)


def extract_pqc_evidence(raw_path: str) -> tuple[bool, str]:
    try:
        text = Path(raw_path).read_text(errors="replace")
    except OSError:
        return False, ""
    for line in text.splitlines():
        if PQC_PATTERN.search(line):
            snippet = " ".join(line.strip().split())
            if len(snippet) > 160:
                snippet = snippet[:157] + "..."
            return True, snippet
    return False, ""


def agg_metric(values: list[float]) -> dict:
    if not values:
        return {"median": None, "min": None, "max": None}
    return {
        "median": round(statistics.median(values), 2),
        "min": round(min(values), 2),
        "max": round(max(values), 2),
    }


def main() -> int:
    if len(sys.argv) != 5:
        print(f"Usage: {sys.argv[0]} <meta.json> <runs.csv> <results.json> <summary.md>", file=sys.stderr)
        return 2

    meta = json.loads(Path(sys.argv[1]).read_text())
    rows = list(csv.DictReader(Path(sys.argv[2]).open()))

    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in rows:
        grouped[(row["tool"], row["scenario"])].append(row)

    results_tools = {}
    for tool_name, tool_meta in meta["tools"].items():
        s1 = grouped.get((tool_name, "1host"), [])
        s10 = grouped.get((tool_name, "10host"), [])

        lat_1 = [float(r["elapsed_ms"]) for r in s1 if r["elapsed_ms"]]
        lat_10 = [float(r["elapsed_ms"]) for r in s10 if r["elapsed_ms"]]
        rss_vals = [float(r["rss_mb"]) for r in (s1 + s10) if r["rss_mb"]]

        pqc_detected = False
        pqc_evidence = ""
        if s1:
            pqc_detected, pqc_evidence = extract_pqc_evidence(s1[0]["raw_file"])

        results_tools[tool_name] = {
            **tool_meta,
            "latency_1host_ms": agg_metric(lat_1),
            "latency_10host_ms": agg_metric(lat_10),
            "peak_rss_mb": agg_metric(rss_vals),
            "pqc_detected": pqc_detected,
            "pqc_evidence": pqc_evidence,
            "exit_codes_1host": [int(r["exit_code"]) for r in s1],
            "exit_codes_10host": [int(r["exit_code"]) for r in s10],
        }

    out = {
        "runs": meta["runs"],
        "port_base": meta["port_base"],
        "host_os": meta["host_os"],
        "host_arch": meta["host_arch"],
        "rss_method": meta["rss_method"],
        "tools": results_tools,
    }
    Path(sys.argv[3]).write_text(json.dumps(out, indent=2) + "\n")

    lines = [
        f"# TLS Scanner Benchmark Summary (runs={meta['runs']}, host={meta['host_os']}/{meta['host_arch']})",
        "",
        "| Tool | Mode / Arch | Version | 1-Host Median (ms) | 10-Host Median (ms) | Peak RSS Median (MB) | Footprint (MB) | PQC (`X25519MLKEM768`) |",
        "|---|---|---|---:|---:|---:|---:|---|",
    ]
    for name, data in results_tools.items():
        l1 = data["latency_1host_ms"]["median"]
        l10 = data["latency_10host_ms"]["median"]
        rss = data["peak_rss_mb"]["median"]
        fp = data.get("footprint_mb")
        fp_str = f"{fp} ({data.get('footprint_type', '')})" if fp is not None else "n/a"
        pqc_str = f"YES: `{data['pqc_evidence']}`" if data["pqc_detected"] else "NO"
        lines.append(
            f"| `{name}` | {data['mode']} (`{data['arch']}`) | {data['version']} | {l1} | {l10} | {rss} | {fp_str} | {pqc_str} |"
        )
    lines.append("")
    lines.append("## Invocations & RSS Measurement")
    lines.append(f"- Native macOS RSS: {meta['rss_method']['native_darwin']}")
    lines.append(f"- Docker Linux RSS: {meta['rss_method']['docker']}")
    for name, data in results_tools.items():
        lines.append(f"- `{name}` 1-host: `{data['invocation_1']}`")
        lines.append(f"- `{name}` 10-host: `{data['invocation_10']}`")
    lines.append("")

    Path(sys.argv[4]).write_text("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
