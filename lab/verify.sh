#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

COMPOSE_FILE="lab/docker-compose.yml"
LIMA_YAML="lab/microvm/lima-qaudit-lab.yaml"
PORT_BASE="${QAUDIT_LAB_PORT_BASE:-18440}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/qaudit-lab-verify.XXXXXX")"
LAB_PID=""
DOCKER_STARTED=0

cleanup() {
  local rc=$?
  if [[ -n "$LAB_PID" ]] && kill -0 "$LAB_PID" 2>/dev/null; then
    kill "$LAB_PID" 2>/dev/null || true
    wait "$LAB_PID" 2>/dev/null || true
  fi
  if [[ "$DOCKER_STARTED" -eq 1 ]] || command -v docker >/dev/null 2>&1; then
    docker compose -f "$COMPOSE_FILE" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT INT TERM

log() {
  printf '[lab/verify] %s\n' "$*"
}

fail() {
  printf '[lab/verify] ERROR: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"
}

assert_cbom17_json() {
  local file="$1"
  local label="$2"
  python3 - "$file" "$label" <<'PY'
import json
import sys

path, label = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

if doc.get("bomFormat") != "CycloneDX":
    raise SystemExit(f"{label}: expected bomFormat=CycloneDX, got {doc.get('bomFormat')!r}")
if doc.get("specVersion") != "1.7":
    raise SystemExit(f"{label}: expected specVersion=1.7, got {doc.get('specVersion')!r}")
components = doc.get("components") or []
if len(components) < 11:
    raise SystemExit(f"{label}: expected >= 11 components, got {len(components)}")
print(f"[lab/verify] {label}: CycloneDX {doc['specVersion']} valid ({len(components)} components)")
PY
}

assert_lab_scan_results() {
  local file="$1"
  local label="$2"
  local mode="$3"
  python3 - "$file" "$label" "$mode" <<'PY'
import json
import sys

path, label, mode = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8") as fh:
    results = json.load(fh)

if not isinstance(results, list):
    raise SystemExit(f"{label}: expected JSON array, got {type(results).__name__}")

by_proto = {}
responded = []
silent_errors = []

def has_wire_response(r):
    if r.get("error"):
        return False
    target = r.get("target", {})
    proto = target.get("transport", "")
    t = (r.get("transcript") or {}).get(proto) or {}
    if not t:
        return False
    # Check protocol-specific wire response indicators.
    if proto in ("tls", "quic", "dtls"):
        return bool(t.get("negotiated_version") or t.get("version") or t.get("cipher_suite"))
    if proto == "ssh":
        return bool(t.get("server_banner") or t.get("banner"))
    if proto == "ikev2":
        return bool(t.get("responded") or t.get("selected_dh") or t.get("negotiated_kex") or t.get("responder_spi"))
    return len(t.get("errors") or []) == 0

for r in results:
    target = r.get("target", {})
    ip = target.get("ip", "")
    port = target.get("port", 0)
    proto = target.get("transport", "")
    if has_wire_response(r):
        responded.append((ip, port, proto))
        by_proto.setdefault(proto, []).append(r)
    else:
        silent_errors.append((ip, port, proto, r.get("error") or ((r.get("transcript") or {}).get(proto) or {}).get("errors")))

# Expect 11 responding personas across tls, quic, dtls, ssh, ikev2.
if len(responded) < 11:
    raise SystemExit(
        f"{label}: expected at least 11 responding personas, got {len(responded)} "
        f"(responded={responded}, errors={silent_errors})"
    )

for expected_proto in ("tls", "quic", "dtls", "ssh", "ikev2"):
    if expected_proto not in by_proto:
        raise SystemExit(f"{label}: missing protocol {expected_proto!r} in responded={responded}")

if len(by_proto["tls"]) < 5:
    raise SystemExit(f"{label}: expected >= 5 TLS/STARTTLS personas, got {len(by_proto['tls'])}")
if len(by_proto["ssh"]) < 2:
    raise SystemExit(f"{label}: expected >= 2 SSH personas, got {len(by_proto['ssh'])}")
if len(by_proto["ikev2"]) < 2:
    raise SystemExit(f"{label}: expected >= 2 IKEv2 personas, got {len(by_proto['ikev2'])}")

# Check that wireguard-stealth (port 18443 in harness, or 172.28.0.9 / 51820 in compose) never responds.
for ip, port, proto in responded:
    if ip == "172.28.0.9" or port in (18443, 51820):
        raise SystemExit(f"{label}: wireguard-stealth ({ip}:{port}) unexpectedly responded")

# Check expected findings on known-vulnerable personas.
findings_count = sum(len(r.get("findings") or []) for r in results)
if findings_count < 8:
    raise SystemExit(f"{label}: expected >= 8 findings across lab personas, got {findings_count}")

print(
    f"[lab/verify] {label} ({mode}): {len(responded)} responding personas verified "
    f"(tls={len(by_proto['tls'])}, ssh={len(by_proto['ssh'])}, ikev2={len(by_proto['ikev2'])}, "
    f"quic={len(by_proto['quic'])}, dtls={len(by_proto['dtls'])}, findings={findings_count}, "
    f"wireguard-stealth=silent)"
)
PY
}

require_cmd go
require_cmd python3
require_cmd docker

log "Building qaudit and qaudit-lab binaries into $TMP_DIR"
QAUDIT_BIN="$TMP_DIR/qaudit"
LAB_BIN="$TMP_DIR/qaudit-lab"
CGO_ENABLED=0 go build -o "$QAUDIT_BIN" ./cmd/qaudit
CGO_ENABLED=0 go build -o "$LAB_BIN" ./lab/cmd/qaudit-lab

# ---------------------------------------------------------------------------
# 1. In-process Go harness (qaudit-lab)
# ---------------------------------------------------------------------------
log "1/3 Starting in-process qaudit-lab on 127.0.0.1 (port-base $PORT_BASE)"
TARGETS_FILE="$TMP_DIR/lab-targets.txt"
"$LAB_BIN" --port-base "$PORT_BASE" --write-targets "$TARGETS_FILE" >"$TMP_DIR/qaudit-lab.log" 2>&1 &
LAB_PID=$!

for _ in $(seq 1 50); do
  if [[ -s "$TARGETS_FILE" ]] && [[ "$(wc -l < "$TARGETS_FILE" | tr -d ' ')" -ge 12 ]]; then
    break
  fi
  if ! kill -0 "$LAB_PID" 2>/dev/null; then
    cat "$TMP_DIR/qaudit-lab.log" >&2 || true
    fail "qaudit-lab exited prematurely"
  fi
  sleep 0.1
done
[[ -s "$TARGETS_FILE" ]] || fail "Timed out waiting for $TARGETS_FILE"

log "1/3 Scanning qaudit-lab targets (JSON + CycloneDX 1.7)"
"$QAUDIT_BIN" scan --offline -f "$TARGETS_FILE" --format json -o "$TMP_DIR/harness-scan.json"
assert_lab_scan_results "$TMP_DIR/harness-scan.json" "in-process harness" "targets-file"

"$QAUDIT_BIN" scan --offline -f "$TARGETS_FILE" --format cbom17 -o "$TMP_DIR/harness-cbom.json"
assert_cbom17_json "$TMP_DIR/harness-cbom.json" "in-process harness"

kill "$LAB_PID" 2>/dev/null || true
wait "$LAB_PID" 2>/dev/null || true
LAB_PID=""
log "1/3 In-process Go harness stopped cleanly"

# ---------------------------------------------------------------------------
# 2. Docker Compose subnet (lab/docker-compose.yml, 172.28.0.0/28)
# ---------------------------------------------------------------------------
log "2/3 Starting Docker Compose subnet ($COMPOSE_FILE)"
DOCKER_STARTED=1
docker compose -f "$COMPOSE_FILE" --profile scanner build --quiet
docker compose -f "$COMPOSE_FILE" up -d

for _ in $(seq 1 30); do
  running_count="$(docker compose -f "$COMPOSE_FILE" ps --status running --services | wc -l | tr -d ' ')"
  if [[ "$running_count" -ge 12 ]]; then
    break
  fi
  sleep 1
done
running_count="$(docker compose -f "$COMPOSE_FILE" ps --status running --services | wc -l | tr -d ' ')"
if [[ "$running_count" -lt 12 ]]; then
  docker compose -f "$COMPOSE_FILE" ps >&2 || true
  fail "Expected 12 running lab containers, found $running_count"
fi
# Brief settle time for container listeners to bind canonical ports.
sleep 2

log "2/3 Running scanner --discover 172.28.0.0/28 (JSON)"
docker compose --progress=quiet -f "$COMPOSE_FILE" run -T --rm scanner \
  scan --offline --discover 172.28.0.0/28 --format json \
  > "$TMP_DIR/compose-discover.json"
assert_lab_scan_results "$TMP_DIR/compose-discover.json" "docker compose" "discover-cidr"

log "2/3 Running scanner explicit URI targets across all 12 personas (JSON)"
docker compose --progress=quiet -f "$COMPOSE_FILE" run -T --rm scanner \
  scan --offline --format json \
  https://172.28.0.2:443 \
  https://172.28.0.3:443 \
  https://172.28.0.4:443 \
  quic://172.28.0.5:443 \
  dtls://172.28.0.6:443 \
  ikev2://172.28.0.7:500 \
  ikev2://172.28.0.8:4500 \
  udp://172.28.0.9:51820 \
  ssh://172.28.0.10:22 \
  ssh://172.28.0.11:22 \
  smtp://172.28.0.12:587 \
  ldap://172.28.0.13:389 \
  > "$TMP_DIR/compose-explicit.json"
assert_lab_scan_results "$TMP_DIR/compose-explicit.json" "docker compose" "explicit-uris"

log "2/3 Running scanner --discover 172.28.0.0/28 --format cbom17"
docker compose --progress=quiet -f "$COMPOSE_FILE" run -T --rm scanner \
  scan --offline --discover 172.28.0.0/28 --format cbom17 \
  > "$TMP_DIR/compose-cbom.json"
assert_cbom17_json "$TMP_DIR/compose-cbom.json" "docker compose"

log "2/3 Tearing down Docker Compose subnet"
docker compose -f "$COMPOSE_FILE" down -v --remove-orphans

# ---------------------------------------------------------------------------
# 3. Lima MicroVM (lab/microvm/)
# ---------------------------------------------------------------------------
if command -v limactl >/dev/null 2>&1; then
  log "3/3 limactl found: running ./lab/microvm/launch-macos.sh start/probe/stop"
  ./lab/microvm/launch-macos.sh start
  MICROVM_TARGETS="$TMP_DIR/microvm-targets.txt"
  ./lab/microvm/launch-macos.sh targets > "$MICROVM_TARGETS"
  "$QAUDIT_BIN" scan --offline -f "$MICROVM_TARGETS" --format json -o "$TMP_DIR/microvm-scan.json"
  assert_lab_scan_results "$TMP_DIR/microvm-scan.json" "lima microvm" "targets-file"
  ./lab/microvm/launch-macos.sh stop
else
  log "3/3 limactl not found on PATH; validating microVM YAML and launcher scripts"
  bash -n lab/microvm/launch-macos.sh lab/microvm/launch-firecracker.sh

  if python3 -c "import yaml" 2>/dev/null; then
    python3 - "$LIMA_YAML" <<'PY'
import sys, yaml
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = yaml.safe_load(fh)
required = ["vmType", "images", "cpus", "memory", "disk", "mounts", "portForwards", "provision"]
missing = [k for k in required if k not in doc]
if missing:
    raise SystemExit(f"Missing required keys in {sys.argv[1]}: {missing}")
print(f"[lab/verify] lima-qaudit-lab.yaml valid (vmType={doc['vmType']}, keys={len(doc)})")
PY
  elif command -v ruby >/dev/null 2>&1; then
    ruby -ryaml -e '
      doc = YAML.safe_load(File.read(ARGV[0]))
      required = %w[vmType images cpus memory disk mounts portForwards provision]
      missing = required.reject { |k| doc.is_a?(Hash) && doc.key?(k) }
      abort("Missing required keys in #{ARGV[0]}: #{missing.join(", ")}") unless missing.empty?
      puts "[lab/verify] lima-qaudit-lab.yaml valid (vmType=#{doc["vmType"]}, keys=#{doc.keys.size})"
    ' "$LIMA_YAML"
  else
    fail "Neither PyYAML nor ruby is available to parse $LIMA_YAML"
  fi
fi

log "All three lab runtimes verified cleanly."
