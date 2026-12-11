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
    r"(X25519MLKEM768|X25519Kyber768|ML-?KEM-?768|MLKEM768|0x11ec)",
    re.IGNORECASE,
)


def extract_pqc_evidence(tool_name: str, raw_path: str) -> tuple[bool, str]:
    try:
        text = Path(raw_path).read_text(errors="replace")
    except OSError:
        return False, ""

    if tool_name in ("qaudit", "qaudit-container"):
        try:
            data = json.loads(text)
            entry = data[0] if isinstance(data, list) and data else data
            tls_info = entry.get("transcript", {}).get("tls", {})
            groups = tls_info.get("pqc_supported_groups") or []
            neg_group = tls_info.get("negotiated_group") or ""
            for g in groups:
                if PQC_PATTERN.search(str(g)):
                    return True, f"pqc_supported_groups={groups}"
            if PQC_PATTERN.search(str(neg_group)):
                return True, f"negotiated_group={neg_group}"
            return False, ""
        except Exception:
            return False, ""

    if tool_name == "sslyze":
        try:
            idx = text.find("{")
            if idx == -1:
                return False, ""
            data = json.loads(text[idx:])
            for res in data.get("server_scan_results", []):
                sg = res.get("scan_result", {}).get("supported_groups", {}).get("result", {})
                pqc_groups = sg.get("supported_post_quantum_groups") or []
                if sg.get("supports_post_quantum_key_exchange") or pqc_groups:
                    return True, f"supported_post_quantum_groups={pqc_groups}"
            return False, ""
        except Exception:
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
        neg = grouped.get((tool_name, "negctrl"), [])

        ok_1 = [r for r in s1 if int(r["exit_code"]) == 0]
        ok_10 = [r for r in s10 if int(r["exit_code"]) == 0]
        failed_1 = len(s1) - len(ok_1)
        failed_10 = len(s10) - len(ok_10)

        exec_1 = [float(r["exec_ms"]) for r in ok_1 if r["exec_ms"]]
        exec_10 = [float(r["exec_ms"]) for r in ok_10 if r["exec_ms"]]
        wall_1 = [float(r["docker_wall_ms"]) for r in ok_1 if r["docker_wall_ms"]]
        wall_10 = [float(r["docker_wall_ms"]) for r in ok_10 if r["docker_wall_ms"]]
        rss_vals = [float(r["rss_mb"]) for r in (ok_1 + ok_10) if r["rss_mb"]]

        pqc_pos, pqc_pos_ev = (False, "")
        if ok_1:
            pqc_pos, pqc_pos_ev = extract_pqc_evidence(tool_name, ok_1[0]["raw_file"])

        pqc_neg, pqc_neg_ev = (False, "")
        if neg and int(neg[0]["exit_code"]) == 0:
            pqc_neg, pqc_neg_ev = extract_pqc_evidence(tool_name, neg[0]["raw_file"])

        results_tools[tool_name] = {
            **tool_meta,
            "exec_latency_1host_ms": agg_metric(exec_1),
            "exec_latency_10host_ms": agg_metric(exec_10),
            "docker_wall_1host_ms": agg_metric(wall_1),
            "docker_wall_10host_ms": agg_metric(wall_10),
            "peak_rss_mb": agg_metric(rss_vals),
            "pqc_detected_positive": pqc_pos,
            "pqc_positive_evidence": pqc_pos_ev,
            "pqc_detected_negative": pqc_neg,
            "pqc_negative_evidence": pqc_neg_ev,
            "failed_runs_1host": failed_1,
            "failed_runs_10host": failed_10,
            "exit_codes_1host": [int(r["exit_code"]) for r in s1],
            "exit_codes_10host": [int(r["exit_code"]) for r in s10],
        }

    out = {
        "runs": meta["runs"],
        "warmup_runs": meta.get("warmup_runs", 0),
        "port_base": meta["port_base"],
        "host_os": meta["host_os"],
        "host_arch": meta["host_arch"],
        "latency_method": meta.get("latency_method", {}),
        "rss_method": meta["rss_method"],
        "tools": results_tools,
    }
    Path(sys.argv[3]).write_text(json.dumps(out, indent=2) + "\n")

    lines = [
        f"# TLS Scanner Benchmark Summary (runs={meta['runs']}, warmup={meta.get('warmup_runs', 0)}, host={meta['host_os']}/{meta['host_arch']})",
        "",
        "| Tool | Mode / Arch | Version | 1-Host Exec (ms) | 10-Host Exec (ms) | 1-Host Docker Wall (ms) | 10-Host Docker Wall (ms) | Peak RSS (MB) | Footprint (MB) | PQC (+0 / +1 negctrl) |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for name, data in results_tools.items():
        e1 = data["exec_latency_1host_ms"]["median"]
        e10 = data["exec_latency_10host_ms"]["median"]
        w1 = data["docker_wall_1host_ms"]["median"]
        w10 = data["docker_wall_10host_ms"]["median"]
        w1_str = f"{w1}" if w1 is not None else "-"
        w10_str = f"{w10}" if w10 is not None else "-"
        rss = data["peak_rss_mb"]["median"]
        fp = data.get("footprint_mb")
        fp_str = f"{fp} ({data.get('footprint_type', '')})" if fp is not None else "n/a"

        pos_str = "YES" if data["pqc_detected_positive"] else "NO"
        neg_str = "FP!" if data["pqc_detected_negative"] else "NO"
        pqc_str = f"+0: {pos_str}, +1: {neg_str}"
        if data["failed_runs_1host"] or data["failed_runs_10host"]:
            pqc_str += f" (FAILED: 1h={data['failed_runs_1host']}, 10h={data['failed_runs_10host']})"

        lines.append(
            f"| `{name}` | {data['mode']} (`{data['arch']}`) | {data['version']} | {e1} | {e10} | {w1_str} | {w10_str} | {rss} | {fp_str} | {pqc_str} |"
        )
    lines.append("")
    lines.append("## Methodology & Invocations")
    lines.append(f"- Native latency: {meta['latency_method']['native']}")
    lines.append(f"- Docker latency: {meta['latency_method']['docker']}")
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
