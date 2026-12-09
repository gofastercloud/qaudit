#!/usr/bin/env python3
"""Live Metasploit External JSON-RPC 2.0 demo invoking real ./build/msf_qaudit_compliance."""
import json
import subprocess
import time

CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
AMBER = "\033[1;33m"
DIM = "\033[2m"
RESET = "\033[0m"


def main():
    proc = subprocess.Popen(
        ["./build/msf_qaudit_compliance"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "describe", "params": {}}) + "\n")
        proc.stdin.flush()
        desc = json.loads(proc.stdout.readline())["result"]
        print(f"{CYAN}msf6 auxiliary(scanner/crypto/qaudit_compliance) >{RESET} info")
        print(f"  {GREEN}Module:{RESET}  {desc['name']}")
        print(f"  {GREEN}Safety:{RESET}  Read-only handshakes · non_exploitative=true · 0 auth attempts\n")
        time.sleep(0.45)

        print(f"{CYAN}msf6 auxiliary(scanner/crypto/qaudit_compliance) >{RESET} run RHOSTS=davebarton.cc POLICIES=auto,asd-ism-2030")
        proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "run",
                    "params": {
                        "RHOSTS": "davebarton.cc",
                        "RPORT": 443,
                        "POLICIES": "auto,asd-ism-2030",
                    },
                }
            )
            + "\n"
        )
        proc.stdin.flush()

        final = None
        while True:
            line = proc.stdout.readline()
            if not line:
                break
            msg = json.loads(line)
            if msg.get("id") == 2:
                final = msg.get("result", {})
                break
        if final:
            breakdown = ", ".join(f"{k}={v}" for k, v in sorted(final.get("policy_breakdown", {}).items()))
            print(f"  {GREEN}[+]{RESET} {final.get('message')}")
            print(f"  {AMBER}[*]{RESET} breakdown: {breakdown}")
            print(f"  {DIM}[*] non_exploitative={final.get('non_exploitative')} · max_severity={final.get('max_severity')}{RESET}")
    finally:
        proc.terminate()
        proc.wait(timeout=3)


if __name__ == "__main__":
    main()
