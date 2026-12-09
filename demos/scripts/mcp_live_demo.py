#!/usr/bin/env python3
"""Live MCP stdio demo driver invoking real ./build/qaudit mcp --stdio."""
import json
import subprocess
import sys
import time

CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
RED = "\033[1;31m"
AMBER = "\033[1;33m"
VIOLET = "\033[1;35m"
DIM = "\033[2m"
RESET = "\033[0m"


def call(proc, req):
    proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def main():
    proc = subprocess.Popen(
        ["./build/qaudit", "mcp", "--stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        init = call(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "claude-agent", "version": "1.0"},
                },
            },
        )
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.flush()
        info = init["result"]["serverInfo"]
        print(f"{CYAN}● Connected:{RESET} {info['title']} ({DIM}v{info['version']}{RESET})\n")
        time.sleep(0.45)

        # 1. Plain-English policy generation
        print(f"{VIOLET}[1/3] tools/call → qaudit_generate_policy{RESET}")
        print(f'  {DIM}description: "Australian government web apps needing PQC & 2026 WebPKI"{RESET}')
        r1 = call(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "qaudit_generate_policy",
                    "arguments": {
                        "description": "Australian government public web apps needing PQC and 2026 WebPKI"
                    },
                },
            },
        )["result"]["structuredContent"]
        print(f"  {GREEN}✓ Validated flag:{RESET}  {r1['policy_flag']}")
        print(f"  {GREEN}✓ CLI command:{RESET}     {r1['cli_command']}\n")
        time.sleep(0.9)

        # 2. Live SSRF defense against AWS/cloud metadata IP
        print(f"{VIOLET}[2/3] tools/call → qaudit_scan_target{RESET} {DIM}(hostile SSRF attempt: 169.254.169.254){RESET}")
        r2 = call(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "qaudit_scan_target",
                    "arguments": {"target": "169.254.169.254"},
                },
            },
        )["result"]
        msg = r2["content"][0]["text"]
        print(f"  {RED}✗ BLOCKED (ResolveAndPin):{RESET} {msg}\n")
        time.sleep(0.9)

        # 3. >64 target sweep HITL HMAC confirmation gate
        print(f"{VIOLET}[3/3] tools/call → qaudit_sweep_estate{RESET} {DIM}(targets: [\"203.0.113.0/25\"] → 128 hosts){RESET}")
        r3 = call(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "qaudit_sweep_estate",
                    "arguments": {"targets": ["203.0.113.0/25"]},
                },
            },
        )["result"]["structuredContent"]
        tok = r3["requestState"][:42] + "…"
        print(f"  {AMBER}⏸ PAUSED ({r3['status']}):{RESET} {r3['promptMessage']}")
        print(f"  {DIM}HMAC requestState:{RESET} {tok}")
    finally:
        proc.terminate()
        proc.wait(timeout=3)


if __name__ == "__main__":
    main()
