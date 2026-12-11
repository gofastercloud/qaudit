#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

RUNS=5
PORT_BASE="${BENCH_PORT_BASE:-18443}"
OUT_DIR=""
QAUDIT_BIN=""
INCLUDE_CONTAINER_QAUDIT=0

usage() {
  cat <<'EOF'
Usage: test/benchmarks/run.sh [options]

Reproducible loopback TLS scanner benchmark harness comparing qaudit against
testssl.sh, sslyze, sslscan, tlsx, and nmap.

Options:
  --runs N                      Number of measured runs per scenario (default: 5)
  --port-base PORT              Base TCP port for targetserver (default: 18443 or $BENCH_PORT_BASE)
  --out-dir DIR                 Output directory for raw logs, results.json, summary.md
  --qaudit-bin PATH             Path to native qaudit binary (built from ./cmd/qaudit if omitted)
  --include-container-qaudit    Also benchmark Linux-containerised qaudit alongside native
  -h, --help                    Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --runs)
      RUNS="$2"
      shift 2
      ;;
    --port-base)
      PORT_BASE="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --qaudit-bin)
      QAUDIT_BIN="$2"
      shift 2
      ;;
    --include-container-qaudit)
      INCLUDE_CONTAINER_QAUDIT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "$RUNS" =~ ^[0-9]+$ ]] || [[ "$RUNS" -lt 1 ]]; then
  echo "Invalid --runs: $RUNS" >&2
  exit 2
fi

if ! [[ "$PORT_BASE" =~ ^[0-9]+$ ]] || [[ "$PORT_BASE" -lt 1 ]] || [[ $((PORT_BASE + 11)) -gt 65535 ]]; then
  echo "Invalid --port-base: $PORT_BASE" >&2
  exit 2
fi

WORK_DIR="$(mktemp -d)"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="${WORK_DIR}/out"
fi
mkdir -p "$OUT_DIR" "${OUT_DIR}/raw"

SERVER_PID=""
cleanup() {
  local rc=$?
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if command -v docker >/dev/null 2>&1; then
    local stray
    stray="$(docker ps -aq --filter label=qaudit-benchmark=1 2>/dev/null || true)"
    if [[ -n "$stray" ]]; then
      docker rm -f $stray >/dev/null 2>&1 || true
    fi
  fi
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT INT TERM

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
if [[ "$HOST_OS" == "Darwin" ]]; then
  SERVER_BIND="0.0.0.0"
  DOCKER_TARGET_HOST="host.docker.internal"
  DOCKER_NET_ARGS=(--add-host=host.docker.internal:host-gateway)
else
  SERVER_BIND="127.0.0.1"
  DOCKER_TARGET_HOST="127.0.0.1"
  DOCKER_NET_ARGS=(--network=host)
fi

echo "==> Building targetserver..."
TARGETSERVER_BIN="${WORK_DIR}/targetserver"
(cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$TARGETSERVER_BIN" ./test/benchmarks/targetserver)

if [[ -z "$QAUDIT_BIN" ]]; then
  echo "==> Building stripped native qaudit..."
  QAUDIT_BIN="${WORK_DIR}/qaudit"
  (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$QAUDIT_BIN" ./cmd/qaudit)
fi

echo "==> Starting targetserver (bind=${SERVER_BIND}, port_base=${PORT_BASE})..."
SERVER_LOG="${WORK_DIR}/targetserver.log"
"$TARGETSERVER_BIN" --bind "$SERVER_BIND" --port-base "$PORT_BASE" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

READY=0
for _ in $(seq 1 50); do
  if grep -q "^READY " "$SERVER_LOG" 2>/dev/null; then
    READY=1
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$SERVER_LOG" >&2
    echo "targetserver exited prematurely" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ "$READY" -ne 1 ]]; then
  cat "$SERVER_LOG" >&2
  echo "targetserver did not become ready in time" >&2
  exit 1
fi
cat "$SERVER_LOG"

echo "==> Building benchmark Docker images..."
build_image() {
  local tag="$1"
  local dockerfile="$2"
  local ctx="$3"
  docker build -q -t "$tag" -f "$dockerfile" "$ctx" >/dev/null
}

build_image "qaudit-bench-testssl:local" "${SCRIPT_DIR}/docker/Dockerfile.testssl" "${SCRIPT_DIR}/docker"
build_image "qaudit-bench-sslyze:local"  "${SCRIPT_DIR}/docker/Dockerfile.sslyze"  "${SCRIPT_DIR}/docker"
build_image "qaudit-bench-sslscan:local" "${SCRIPT_DIR}/docker/Dockerfile.sslscan" "${SCRIPT_DIR}/docker"
build_image "qaudit-bench-tlsx:local"    "${SCRIPT_DIR}/docker/Dockerfile.tlsx"    "${SCRIPT_DIR}/docker"
build_image "qaudit-bench-nmap:local"    "${SCRIPT_DIR}/docker/Dockerfile.nmap"    "${SCRIPT_DIR}/docker"

if [[ "$INCLUDE_CONTAINER_QAUDIT" -eq 1 ]]; then
  QAUDIT_CTX="${WORK_DIR}/qaudit-docker-ctx"
  mkdir -p "$QAUDIT_CTX"
  GO_ARCH="$(go env GOARCH)"
  (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$GO_ARCH" go build -trimpath -ldflags="-s -w" -o "${QAUDIT_CTX}/qaudit" ./cmd/qaudit)
  build_image "qaudit-bench-qaudit:local" "${SCRIPT_DIR}/docker/Dockerfile.qaudit" "$QAUDIT_CTX"
fi

# Generate target files for 10-host batch (port_base+2 .. port_base+11)
NATIVE_TARGETS_10="${WORK_DIR}/targets_native_10.txt"
DOCKER_TARGETS_10="${WORK_DIR}/targets_docker_10.txt"
: >"$NATIVE_TARGETS_10"
: >"$DOCKER_TARGETS_10"
NMAP_PORTS_10=""
for offset in $(seq 2 11); do
  p=$((PORT_BASE + offset))
  echo "127.0.0.1:${p}" >>"$NATIVE_TARGETS_10"
  echo "${DOCKER_TARGET_HOST}:${p}" >>"$DOCKER_TARGETS_10"
  if [[ -z "$NMAP_PORTS_10" ]]; then
    NMAP_PORTS_10="${p}"
  else
    NMAP_PORTS_10="${NMAP_PORTS_10},${p}"
  fi
done

P0=$((PORT_BASE + 0))
P1=$((PORT_BASE + 1))

# Capture tool versions & footprints
META_FILE="${OUT_DIR}/meta.json"
python3 - "$META_FILE" "$QAUDIT_BIN" "$INCLUDE_CONTAINER_QAUDIT" "$HOST_OS" "$HOST_ARCH" "$RUNS" "$PORT_BASE" <<'PYEOF'
import json, os, subprocess, sys

meta_path, qaudit_bin, inc_container, host_os, host_arch, runs, port_base = sys.argv[1:]

def run_cmd(cmd):
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=20)
        return out.strip()
    except Exception as e:
        return f"error: {e}"

def docker_image_size_mb(img):
    try:
        out = subprocess.check_output(["docker", "image", "inspect", img, "--format", "{{.Size}}"], text=True, timeout=10).strip()
        return round(int(out) / (1024 * 1024), 2)
    except Exception:
        return None

qaudit_ver = run_cmd([qaudit_bin, "version"]).splitlines()[0]
qaudit_size_mb = round(os.path.getsize(qaudit_bin) / (1024 * 1024), 2)

tools = {
    "qaudit": {
        "mode": "native",
        "arch": f"{host_os}/{host_arch}",
        "version": qaudit_ver,
        "footprint_mb": qaudit_size_mb,
        "footprint_type": "binary",
        "invocation_1": f"qaudit scan 127.0.0.1:{port_base} --format json --quiet --offline",
        "invocation_10": "qaudit scan -f targets_10.txt --format json --quiet --offline",
    },
    "testssl.sh": {
        "mode": "docker",
        "image": "qaudit-bench-testssl:local (debian:13-slim)",
        "arch": "linux/" + ("arm64" if host_arch in ("arm64", "aarch64") else host_arch),
        "version": run_cmd(["docker", "run", "--rm", "--label", "qaudit-benchmark=1", "qaudit-bench-testssl:local", "sh", "-c", "testssl --version 2>&1 | sed 's/\\x1b\\[[0-9;]*m//g' | grep -m1 'testssl' | xargs"]),
        "footprint_mb": docker_image_size_mb("qaudit-bench-testssl:local"),
        "footprint_type": "docker_image",
        "invocation_1": "testssl --quiet --fast --fs --color 0 <host>:<port>",
        "invocation_10": "testssl --quiet --fast --fs --color 0 --file targets_10.txt",
    },
    "sslyze": {
        "mode": "docker",
        "image": "qaudit-bench-sslyze:local (nablac0d3/sslyze:latest)",
        "arch": "linux/" + ("arm64" if host_arch in ("arm64", "aarch64") else host_arch),
        "version": "sslyze " + run_cmd(["docker", "run", "--rm", "--label", "qaudit-benchmark=1", "qaudit-bench-sslyze:local", "python", "-c", "import sslyze.__version__ as v; print(v.__version__)"]),
        "footprint_mb": docker_image_size_mb("qaudit-bench-sslyze:local"),
        "footprint_type": "docker_image",
        "invocation_1": "sslyze --tlsv1_2 --tlsv1_3 --supported_groups --certinfo --json_out - <host>:<port>",
        "invocation_10": "sslyze --tlsv1_2 --tlsv1_3 --supported_groups --certinfo --json_out - --targets_in targets_10.txt",
    },
    "sslscan": {
        "mode": "docker",
        "image": "qaudit-bench-sslscan:local (debian:13-slim)",
        "arch": "linux/" + ("arm64" if host_arch in ("arm64", "aarch64") else host_arch),
        "version": run_cmd(["docker", "run", "--rm", "--label", "qaudit-benchmark=1", "qaudit-bench-sslscan:local", "sh", "-c", "sslscan --version 2>&1 | sed 's/\\x1b\\[[0-9;]*m//g' | tr '\\n' ' ' | xargs"]),
        "footprint_mb": docker_image_size_mb("qaudit-bench-sslscan:local"),
        "footprint_type": "docker_image",
        "invocation_1": "sslscan --no-colour --show-groups <host>:<port>",
        "invocation_10": "sslscan --no-colour --show-groups --targets=targets_10.txt",
    },
    "tlsx": {
        "mode": "docker",
        "image": "qaudit-bench-tlsx:local (projectdiscovery/tlsx:latest)",
        "arch": "linux/" + ("arm64" if host_arch in ("arm64", "aarch64") else host_arch),
        "version": "tlsx " + run_cmd(["docker", "run", "--rm", "--label", "qaudit-benchmark=1", "qaudit-bench-tlsx:local", "sh", "-c", "tlsx -version 2>&1 | grep -m1 'Current version' | awk '{print $NF}'"]),
        "footprint_mb": docker_image_size_mb("qaudit-bench-tlsx:local"),
        "footprint_type": "docker_image",
        "invocation_1": "tlsx -u <host>:<port> -silent -json -tls-version -cipher",
        "invocation_10": "tlsx -l targets_10.txt -silent -json -tls-version -cipher",
    },
    "nmap": {
        "mode": "docker",
        "image": "qaudit-bench-nmap:local (instrumentisto/nmap:latest)",
        "arch": "linux/" + ("arm64" if host_arch in ("arm64", "aarch64") else host_arch),
        "version": run_cmd(["docker", "run", "--rm", "--label", "qaudit-benchmark=1", "qaudit-bench-nmap:local", "sh", "-c", "nmap --version | head -n 1"]),
        "footprint_mb": docker_image_size_mb("qaudit-bench-nmap:local"),
        "footprint_type": "docker_image",
        "invocation_1": "nmap -Pn -n --script ssl-enum-ciphers -p <port> <host>",
        "invocation_10": "nmap -Pn -n --script ssl-enum-ciphers -p <p2..p11> <host>",
    },
}

if inc_container == "1":
    tools["qaudit-container"] = {
        "mode": "docker",
        "image": "qaudit-bench-qaudit:local (alpine:3.22.1)",
        "arch": "linux/" + ("arm64" if host_arch in ("arm64", "aarch64") else host_arch),
        "version": run_cmd(["docker", "run", "--rm", "--label", "qaudit-benchmark=1", "qaudit-bench-qaudit:local", "qaudit", "version"]).splitlines()[0],
        "footprint_mb": docker_image_size_mb("qaudit-bench-qaudit:local"),
        "footprint_type": "docker_image",
        "invocation_1": f"qaudit scan <host>:{port_base} --format json --quiet --offline",
        "invocation_10": "qaudit scan -f targets_10.txt --format json --quiet --offline",
    }

meta = {
    "runs": int(runs),
    "warmup_runs": 1,
    "port_base": int(port_base),
    "host_os": host_os,
    "host_arch": host_arch,
    "latency_method": {
        "native": "Outer process wall-clock (ns -> ms) after 1 untimed warmup",
        "docker": "In-container execution wall-clock (GNU date +%s%N -> ms) excluding docker run startup, plus outer docker run wall-clock recorded separately",
    },
    "rss_method": {
        "native_darwin": "/usr/bin/time -l (maximum resident set size, bytes -> MB)",
        "native_linux": "/usr/bin/time -v (Maximum resident set size, kbytes -> MB)",
        "docker": "/usr/bin/time -v -o /tmp/bench_time.out inside container (Maximum resident set size, kbytes -> MB)",
    },
    "tools": tools,
}
with open(meta_path, "w") as f:
    json.dump(meta, f, indent=2)
PYEOF

RUNS_CSV="${OUT_DIR}/runs.csv"
echo "tool,scenario,run,exec_ms,docker_wall_ms,rss_mb,exit_code,raw_file" >"$RUNS_CSV"

measure_native() {
  local tool="$1"
  local scenario="$2"
  local run_idx="$3"
  local record="$4"
  shift 4

  local raw_file="${OUT_DIR}/raw/${tool}_${scenario}_run${run_idx}.txt"
  local time_file="${WORK_DIR}/time_${tool}_${scenario}_${run_idx}.txt"

  local start_ns end_ns elapsed_ms rc rss_mb
  start_ns="$(python3 -c 'import time; print(time.perf_counter_ns())')"
  set +e
  if [[ "$HOST_OS" == "Darwin" ]]; then
    /usr/bin/time -l "$@" >"$raw_file" 2>"$time_file"
    rc=$?
  else
    /usr/bin/time -v -o "$time_file" "$@" >"$raw_file" 2>&1
    rc=$?
  fi
  set -e
  end_ns="$(python3 -c 'import time; print(time.perf_counter_ns())')"
  elapsed_ms="$(python3 -c "print(round((${end_ns} - ${start_ns}) / 1e6, 2))")"

  rss_mb="$(python3 - "$HOST_OS" "$time_file" <<'PYEOF'
import re, sys
host_os, path = sys.argv[1], sys.argv[2]
txt = open(path, errors="replace").read()
if host_os == "Darwin":
    m = re.search(r"(\d+)\s+maximum resident set size", txt)
    print(round(int(m.group(1)) / (1024 * 1024), 2) if m else "")
else:
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", txt)
    print(round(int(m.group(1)) / 1024, 2) if m else "")
PYEOF
)"
  if [[ "$record" -eq 1 ]]; then
    echo "${tool},${scenario},${run_idx},${elapsed_ms},,${rss_mb},${rc},${raw_file}" >>"$RUNS_CSV"
  fi
}

measure_docker() {
  local tool="$1"
  local scenario="$2"
  local run_idx="$3"
  local record="$4"
  local image="$5"
  shift 5

  local raw_file="${OUT_DIR}/raw/${tool}_${scenario}_run${run_idx}.txt"
  local combined_file="${WORK_DIR}/docker_${tool}_${scenario}_${run_idx}.txt"

  local start_ns end_ns outer_ms
  start_ns="$(python3 -c 'import time; print(time.perf_counter_ns())')"
  set +e
  docker run --rm --label qaudit-benchmark=1 \
    "${DOCKER_NET_ARGS[@]}" \
    -v "${DOCKER_TARGETS_10}:/bench/targets_10.txt:ro" \
    "$image" \
    sh -c 't0=$(date +%s%N); /usr/bin/time -v -o /tmp/bench_time.out "$@"; rc=$?; t1=$(date +%s%N); printf "\n__BENCH_META_START__\nrc=%s\nt0=%s\nt1=%s\n" "$rc" "$t0" "$t1"; cat /tmp/bench_time.out; exit "$rc"' _ "$@" >"$combined_file" 2>&1
  set -e
  end_ns="$(python3 -c 'import time; print(time.perf_counter_ns())')"
  outer_ms="$(python3 -c "print(round((${end_ns} - ${start_ns}) / 1e6, 2))")"

  local parsed
  parsed="$(python3 - "$combined_file" "$raw_file" <<'PYEOF'
import re, sys
combined_path, raw_path = sys.argv[1], sys.argv[2]
txt = open(combined_path, errors="replace").read()
marker = "\n__BENCH_META_START__\n"
if marker in txt:
    scanner_out, meta_out = txt.split(marker, 1)
else:
    scanner_out, meta_out = txt, ""
with open(raw_path, "w") as f:
    f.write(scanner_out)

rc_m = re.search(r"^rc=(\d+)$", meta_out, re.M)
t0_m = re.search(r"^t0=(\d+)$", meta_out, re.M)
t1_m = re.search(r"^t1=(\d+)$", meta_out, re.M)
rss_m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", meta_out)

rc = rc_m.group(1) if rc_m else "1"
exec_ms = ""
if t0_m and t1_m:
    exec_ms = str(round((int(t1_m.group(1)) - int(t0_m.group(1))) / 1e6, 2))
rss_mb = str(round(int(rss_m.group(1)) / 1024, 2)) if rss_m else ""
print(f"{exec_ms},{rss_mb},{rc}")
PYEOF
)"
  local exec_ms rss_mb rc
  IFS=',' read -r exec_ms rss_mb rc <<<"$parsed"

  if [[ "$record" -eq 1 ]]; then
    echo "${tool},${scenario},${run_idx},${exec_ms},${outer_ms},${rss_mb},${rc},${raw_file}" >>"$RUNS_CSV"
  fi
}

echo "==> Running 1 untimed warmup + negative control (+1) per tool..."
measure_native "qaudit" "negctrl" 0 1 "$QAUDIT_BIN" scan "127.0.0.1:${P1}" --format json --quiet --offline
if [[ "$INCLUDE_CONTAINER_QAUDIT" -eq 1 ]]; then
  measure_docker "qaudit-container" "negctrl" 0 1 "qaudit-bench-qaudit:local" qaudit scan "${DOCKER_TARGET_HOST}:${P1}" --format json --quiet --offline
fi
measure_docker "testssl.sh" "negctrl" 0 1 "qaudit-bench-testssl:local" testssl --quiet --fast --fs --color 0 "${DOCKER_TARGET_HOST}:${P1}"
measure_docker "sslyze"     "negctrl" 0 1 "qaudit-bench-sslyze:local"  sslyze --tlsv1_2 --tlsv1_3 --supported_groups --certinfo --json_out - "${DOCKER_TARGET_HOST}:${P1}"
measure_docker "sslscan"    "negctrl" 0 1 "qaudit-bench-sslscan:local" sslscan --no-colour --show-groups "${DOCKER_TARGET_HOST}:${P1}"
measure_docker "tlsx"       "negctrl" 0 1 "qaudit-bench-tlsx:local"    tlsx -u "${DOCKER_TARGET_HOST}:${P1}" -silent -json -tls-version -cipher
measure_docker "nmap"       "negctrl" 0 1 "qaudit-bench-nmap:local"    nmap -Pn -n --script ssl-enum-ciphers -p "$P1" "$DOCKER_TARGET_HOST"

echo "==> Running benchmarks (${RUNS} timed run(s) per scenario)..."
for r in $(seq 1 "$RUNS"); do
  echo "  -> Run ${r}/${RUNS}: qaudit (native)"
  measure_native "qaudit" "1host"  "$r" 1 "$QAUDIT_BIN" scan "127.0.0.1:${P0}" --format json --quiet --offline
  measure_native "qaudit" "10host" "$r" 1 "$QAUDIT_BIN" scan -f "$NATIVE_TARGETS_10" --format json --quiet --offline

  if [[ "$INCLUDE_CONTAINER_QAUDIT" -eq 1 ]]; then
    echo "  -> Run ${r}/${RUNS}: qaudit-container"
    measure_docker "qaudit-container" "1host"  "$r" 1 "qaudit-bench-qaudit:local" qaudit scan "${DOCKER_TARGET_HOST}:${P0}" --format json --quiet --offline
    measure_docker "qaudit-container" "10host" "$r" 1 "qaudit-bench-qaudit:local" qaudit scan -f /bench/targets_10.txt --format json --quiet --offline
  fi

  echo "  -> Run ${r}/${RUNS}: testssl.sh"
  measure_docker "testssl.sh" "1host"  "$r" 1 "qaudit-bench-testssl:local" testssl --quiet --fast --fs --color 0 "${DOCKER_TARGET_HOST}:${P0}"
  measure_docker "testssl.sh" "10host" "$r" 1 "qaudit-bench-testssl:local" testssl --quiet --fast --fs --color 0 --file /bench/targets_10.txt

  echo "  -> Run ${r}/${RUNS}: sslyze"
  measure_docker "sslyze" "1host"  "$r" 1 "qaudit-bench-sslyze:local" sslyze --tlsv1_2 --tlsv1_3 --supported_groups --certinfo --json_out - "${DOCKER_TARGET_HOST}:${P0}"
  measure_docker "sslyze" "10host" "$r" 1 "qaudit-bench-sslyze:local" sslyze --tlsv1_2 --tlsv1_3 --supported_groups --certinfo --json_out - --targets_in /bench/targets_10.txt

  echo "  -> Run ${r}/${RUNS}: sslscan"
  measure_docker "sslscan" "1host"  "$r" 1 "qaudit-bench-sslscan:local" sslscan --no-colour --show-groups "${DOCKER_TARGET_HOST}:${P0}"
  measure_docker "sslscan" "10host" "$r" 1 "qaudit-bench-sslscan:local" sslscan --no-colour --show-groups --targets=/bench/targets_10.txt

  echo "  -> Run ${r}/${RUNS}: tlsx"
  measure_docker "tlsx" "1host"  "$r" 1 "qaudit-bench-tlsx:local" tlsx -u "${DOCKER_TARGET_HOST}:${P0}" -silent -json -tls-version -cipher
  measure_docker "tlsx" "10host" "$r" 1 "qaudit-bench-tlsx:local" tlsx -l /bench/targets_10.txt -silent -json -tls-version -cipher

  echo "  -> Run ${r}/${RUNS}: nmap"
  measure_docker "nmap" "1host"  "$r" 1 "qaudit-bench-nmap:local" nmap -Pn -n --script ssl-enum-ciphers -p "$P0" "$DOCKER_TARGET_HOST"
  measure_docker "nmap" "10host" "$r" 1 "qaudit-bench-nmap:local" nmap -Pn -n --script ssl-enum-ciphers -p "$NMAP_PORTS_10" "$DOCKER_TARGET_HOST"
done

echo "==> Summarising results..."
python3 "${SCRIPT_DIR}/summarize.py" "$META_FILE" "$RUNS_CSV" "${OUT_DIR}/results.json" "${OUT_DIR}/summary.md"

echo "==> Benchmark complete!"
echo "    JSON:     ${OUT_DIR}/results.json"
echo "    Markdown: ${OUT_DIR}/summary.md"
