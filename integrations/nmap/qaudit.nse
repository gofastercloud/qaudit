-- qaudit.nse — Standalone Nmap NSE script delegating Five Eyes PQC & CISA KEV
-- compliance auditing to a local qauditd UNIX socket or the qaudit CLI.
-- License: Apache-2.0 (zero Nmap source code or headers bundled).

local json = require "json"
local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"

description = [[
Queries a local qauditd UNIX domain socket (/run/qaudit.sock) via JSON-RPC 2.0
or falls back to `qaudit scan --format json <target>:<port>` to audit endpoints
for Post-Quantum Cryptography (RFC 10024 ML-KEM, ML-DSA, RFC 9370 IKEv2 ADDKE),
Five Eyes compliance (NIST IR 8547, NSA CNSA 2.0, ASD ISM-1917, UK NCSC, CCCS
ITSM.40.001, NZISM), CA/B Forum 2026, and CISA KEV / VEX vulnerability status.
]]

---
-- @usage
-- nmap -sV -p 22,443,500,8443 --script qaudit <target>
-- nmap -p 443 --script qaudit --script-args 'qaudit.policies="nist-ir-8547,nsa-cnsa-2.0,asd-ism-2030"' <target>
--
-- @args qaudit.sock     Path to qauditd JSON-RPC UNIX socket (default: /run/qaudit.sock).
-- @args qaudit.bin      Path to qaudit CLI binary (default: qaudit).
-- @args qaudit.policies Comma-separated policy list (default: all Five Eyes + CA/B 2026 + Chrome 164).
-- @args qaudit.offline  Set to "true" to pass offline=true in JSON-RPC / --offline to CLI.
--
-- @output
-- PORT    STATE SERVICE
-- 443/tcp open  https
-- | qaudit:
-- |   Target: 192.0.2.10:443 (tls)
-- |   Handshake: TLS 1.3 | Cipher: TLS_AES_256_GCM_SHA384 | Group: X25519MLKEM768
-- |   PQC Readiness: groups=[X25519MLKEM768] pure_mlkem=[] mldsa_sigs=[]
-- |   Five Eyes PQC Compliance:
-- |     [MEDIUM] CNSA2-MLKEM-1024 (nsa-cnsa-2.0): Endpoint does not negotiate CNSA 2.0 ML-KEM-1024 (sunset: 2030-12-31)
-- |   CISA KEV & Vulnerabilities: none
-- |_  Summary: findings=1 max_severity=MEDIUM kev=0

author = "qaudit Contributors"
license = "Apache-2.0"
categories = {"safe", "discovery", "version"}

local DEFAULT_SOCK = "/run/qaudit.sock"
local DEFAULT_BIN = "qaudit"
local DEFAULT_POLICIES = {
  "cabf-2026",
  "chrome-164",
  "nist-ir-8547",
  "nsa-cnsa-2.0",
  "asd-ism-2030",
  "uk-ncsc-2035",
  "canada-itsm-40-001",
  "nzism-pqc",
}

local CRYPTO_PORT_RULE = shortport.port_or_service(
  {21, 22, 25, 110, 143, 389, 443, 465, 500, 587, 636, 853, 993, 995, 3306, 3389, 4500, 5222, 5432, 8443},
  {"https", "ssl", "tls", "ssh", "isakmp", "ikev2", "smtp", "imap", "pop3", "ldap", "ldaps", "ftp", "postgres", "mysql", "ms-wbt-server", "quic", "domain-s"}
)

portrule = function(host, port)
  if port.state ~= "open" and port.state ~= "open|filtered" then
    return false
  end
  return shortport.ssl(host, port) or CRYPTO_PORT_RULE(host, port)
end

local function is_safe_token(val, pattern)
  if type(val) ~= "string" or val == "" then
    return false
  end
  return val:match(pattern) ~= nil
end

local function shell_quote(s)
  return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

local function split_policies(raw)
  if type(raw) ~= "string" or raw == "" then
    return DEFAULT_POLICIES
  end
  local out = {}
  for item in raw:gmatch("[^,]+") do
    local trimmed = item:gsub("^%s+", ""):gsub("%s+$", "")
    if is_safe_token(trimmed, "^[A-Za-z0-9._%-]+$") then
      table.insert(out, trimmed)
    end
  end
  if #out == 0 then
    return DEFAULT_POLICIES
  end
  return out
end

local function exec_succeeded(ok, _, code)
  if type(ok) == "boolean" then
    return ok
  end
  if type(ok) == "number" then
    return ok == 0
  end
  return code == 0
end

local function read_file_all(path)
  local f = io.open(path, "rb")
  if not f then
    return nil
  end
  local data = f:read("*a")
  f:close()
  return data
end

local function write_file_all(path, content)
  local f = io.open(path, "wb")
  if not f then
    return false
  end
  f:write(content)
  f:close()
  return true
end

local function target_spec_for_host_port(host, port)
  local target_host = host.targetname
  if not is_safe_token(target_host, "^[A-Za-z0-9%.%-_:]+$") then
    target_host = host.ip
  end
  if not is_safe_token(target_host, "^[A-Za-z0-9%.%-_:]+$") then
    return nil, nil
  end
  local port_num = tonumber(port.number)
  if not port_num or port_num < 1 or port_num > 65535 then
    return nil, nil
  end
  port_num = math.floor(port_num)

  -- Bracket IPv6 literals when formatting host:port.
  local formatted_host = target_host
  if target_host:find(":", 1, true) and not target_host:match("^%[.*%]$") then
    formatted_host = "[" .. target_host .. "]"
  end

  local scheme_target = formatted_host .. ":" .. tostring(port_num)
  if port.protocol == "udp" then
    if port_num == 500 or port_num == 4500 then
      scheme_target = "ikev2://" .. scheme_target
    elseif port_num == 443 or port_num == 853 or (port.service and port.service:find("quic", 1, true)) then
      scheme_target = "quic://" .. scheme_target
    else
      scheme_target = "dtls://" .. scheme_target
    end
  end

  return formatted_host .. ":" .. tostring(port_num), scheme_target, target_host, port_num
end

local function query_unix_socket(sock_path, target_arg, port_num, policies, offline)
  if not is_safe_token(sock_path, "^[A-Za-z0-9%./_%-]+$") then
    return nil, "invalid qaudit.sock path"
  end
  if not exec_succeeded(os.execute("test -S " .. shell_quote(sock_path))) then
    return nil, "unix socket unavailable"
  end

  local payload = json.generate({
    jsonrpc = "2.0",
    id = 1,
    method = "scan",
    params = {
      targets = {target_arg},
      ports = {port_num},
      policies = policies,
      offline = offline,
    },
  })

  local req_file = os.tmpname()
  local resp_file = os.tmpname()
  if not write_file_all(req_file, payload .. "\n") then
    os.remove(req_file)
    os.remove(resp_file)
    return nil, "failed writing JSON-RPC request"
  end

  -- Query /run/qaudit.sock using socat if present, else OpenBSD/nmap nc -U.
  local cmd = string.format(
    "(command -v socat >/dev/null 2>&1 && socat -T 15 - UNIX-CONNECT:%s < %s > %s 2>/dev/null) || nc -U -w 15 %s < %s > %s 2>/dev/null",
    shell_quote(sock_path), shell_quote(req_file), shell_quote(resp_file),
    shell_quote(sock_path), shell_quote(req_file), shell_quote(resp_file)
  )
  local ok, _, code = os.execute(cmd)
  local raw = read_file_all(resp_file)
  os.remove(req_file)
  os.remove(resp_file)

  if not exec_succeeded(ok, nil, code) or not raw or raw == "" then
    return nil, "qaudit.sock query failed"
  end

  local first_line = raw:match("^([^\r\n]+)") or raw
  local parsed_ok, decoded = json.parse(first_line)
  if not parsed_ok or type(decoded) ~= "table" then
    return nil, "invalid JSON-RPC response from qaudit.sock"
  end
  if decoded.error then
    return nil, "qaudit.sock error: " .. tostring(decoded.error.message or "unknown")
  end
  if type(decoded.result) ~= "table" then
    return nil, "missing result in JSON-RPC response"
  end
  if decoded.result[1] then
    return decoded.result[1], nil
  end
  return decoded.result, nil
end

local function query_cli_fallback(bin_path, host_port_arg, scheme_target, policies, offline)
  if not is_safe_token(bin_path, "^[A-Za-z0-9%./_%-]+$") then
    return nil, "invalid qaudit.bin path"
  end
  local target_arg = host_port_arg
  if scheme_target ~= host_port_arg then
    target_arg = scheme_target
  end

  local out_file = os.tmpname()
  local policy_flag = table.concat(policies, ",")
  local offline_flag = offline and " --offline" or ""
  local cmd = string.format(
    "%s scan --format json --policy %s%s %s > %s 2>/dev/null",
    shell_quote(bin_path),
    shell_quote(policy_flag),
    offline_flag,
    shell_quote(target_arg),
    shell_quote(out_file)
  )

  local ok, _, code = os.execute(cmd)
  local raw = read_file_all(out_file)
  os.remove(out_file)

  -- qaudit exits 0 (pass), 1 (policy failure), or 3 (KEV failure) while still emitting valid JSON.
  if not raw or raw == "" then
    if not exec_succeeded(ok, nil, code) then
      return nil, "qaudit CLI execution failed"
    end
    return nil, "empty JSON output from qaudit CLI"
  end

  local parsed_ok, decoded = json.parse(raw)
  if not parsed_ok or type(decoded) ~= "table" then
    return nil, "invalid JSON output from qaudit CLI"
  end
  if type(decoded.results) == "table" and decoded.results[1] then
    return decoded.results[1], nil
  end
  if decoded[1] then
    return decoded[1], nil
  end
  return decoded, nil
end

local function join_list(tbl)
  if type(tbl) ~= "table" or #tbl == 0 then
    return "none"
  end
  local parts = {}
  for _, v in ipairs(tbl) do
    table.insert(parts, tostring(v))
  end
  return table.concat(parts, ", ")
end

local function is_five_eyes_policy(pol)
  local p = tostring(pol or ""):lower()
  return p == "nist-ir-8547"
    or p == "nsa-cnsa-2.0"
    or p == "asd-ism-2030"
    or p == "uk-ncsc-2035"
    or p == "canada-itsm-40-001"
    or p == "nzism-pqc"
end

local function format_scan_result(res, source_label)
  local out = stdnse.output_table()
  local tgt = type(res.target) == "table" and res.target or {}
  local target_name = (tgt.fqdn and tgt.fqdn ~= "" and tgt.fqdn) or tgt.ip or "unknown"
  out["Source"] = source_label
  out["Target"] = string.format("%s:%s (%s)", target_name, tostring(tgt.port or "?"), tostring(tgt.transport or "tls"))

  local tx = type(res.transcript) == "table" and res.transcript or {}
  if type(tx.tls) == "table" then
    local t = tx.tls
    out["TLS Handshake"] = string.format(
      "version=%s cipher=%s group=%s",
      tostring(t.negotiated_version or "unknown"),
      tostring(t.negotiated_cipher or "unknown"),
      tostring(t.negotiated_group or "unknown")
    )
    out["PQC Readiness"] = string.format(
      "groups=[%s] pure_mlkem=[%s] mldsa_sigs=[%s] draft_kyber_only=%s middlebox_drop=%s hrr_downgrade=%s",
      join_list(t.pqc_supported_groups),
      join_list(t.pure_mlkem_groups),
      join_list(t.mldsa_signature_schemes),
      tostring(t.obsolete_draft_kyber_only == true),
      tostring(t.middlebox_pqc_clienthello_drop == true),
      tostring(t.hrr_pqc_downgrade == true)
    )
  elseif type(tx.quic) == "table" then
    local q = tx.quic
    out["QUIC Handshake"] = string.format(
      "version=%s cipher=%s group=%s alpn=%s",
      tostring(q.version or "unknown"),
      tostring(q.negotiated_cipher or "unknown"),
      tostring(q.negotiated_group or "unknown"),
      tostring(q.alpn or "none")
    )
    out["PQC Readiness"] = string.format(
      "groups=[%s] multi_datagram_pqc=%s",
      join_list(q.pqc_supported_groups),
      tostring(q.multi_datagram_pqc == true)
    )
  elseif type(tx.ssh) == "table" then
    local s = tx.ssh
    out["SSH"] = string.format("banner=%s terrapin=%s strict_kex=%s", tostring(s.banner or "unknown"), tostring(s.terrapin or "unknown"), tostring(s.strict_kex_supported == true))
    out["PQC Readiness"] = string.format("kex=[%s] host_keys=[%s]", join_list(s.pqc_kex), join_list(s.pqc_host_keys))
  elseif type(tx.ikev2) == "table" then
    local i = tx.ikev2
    out["IKEv2"] = string.format("proposal=%s intermediate=%s natt=%s", tostring(i.selected_proposal or "none"), tostring(i.intermediate_supported == true), tostring(i.natt_port_4500 == true))
    out["PQC Readiness"] = string.format("addke_mlkem=[%s]", join_list(i.addke_mlkem_supported))
  end

  local five_eyes = {}
  local other_findings = {}
  if type(res.findings) == "table" then
    for _, f in ipairs(res.findings) do
      local line = string.format(
        "[%s] %s (%s): %s%s",
        tostring(f.severity or "INFO"),
        tostring(f.rule_id or "RULE"),
        tostring(f.policy or "policy"),
        tostring(f.title or ""),
        (f.sunset_date and f.sunset_date ~= "" and (" [sunset: " .. f.sunset_date .. "]")) or ""
      )
      if is_five_eyes_policy(f.policy) then
        table.insert(five_eyes, line)
      else
        table.insert(other_findings, line)
      end
    end
  end

  if #five_eyes > 0 then
    out["Five Eyes PQC Compliance"] = five_eyes
  else
    out["Five Eyes PQC Compliance"] = "PASS (0 Five Eyes findings)"
  end
  if #other_findings > 0 then
    out["Protocol & CA/B Findings"] = other_findings
  end

  local kev_count = 0
  local vuln_lines = {}
  if type(res.vulnerabilities) == "table" then
    for _, v in ipairs(res.vulnerabilities) do
      local tag = ""
      if type(v.kev) == "table" then
        kev_count = kev_count + 1
        tag = string.format("[KEV due=%s ransomware=%s] ", tostring(v.kev.due_date or "?"), tostring(v.kev.known_ransomware_campaign_use or "?"))
      end
      local epss_str = ""
      if type(v.epss) == "table" and v.epss.score then
        epss_str = string.format(" epss=%.4f", tonumber(v.epss.score) or 0)
      end
      table.insert(vuln_lines, string.format(
        "%s%s (%s) tier=%s vex=%s%s",
        tag,
        tostring(v.cve_id or "CVE"),
        tostring(v.component_name or "component"),
        tostring(v.evidence_tier or "?"),
        tostring(v.vex_state or "?"),
        epss_str
      ))
    end
  end

  if #vuln_lines > 0 then
    out["CISA KEV & Vulnerabilities"] = vuln_lines
  else
    out["CISA KEV & Vulnerabilities"] = "none"
  end

  local sum = type(res.summary) == "table" and res.summary or {}
  out["Summary"] = string.format(
    "findings=%s max_severity=%s kev=%d duration_ms=%s",
    tostring(sum.total_findings or 0),
    tostring(sum.max_severity or "INFO"),
    kev_count,
    tostring(sum.duration_ms or 0)
  )

  return stdnse.format_output(true, out)
end

action = function(host, port)
  local host_port, scheme_target, _, port_num = target_spec_for_host_port(host, port)
  if not host_port then
    return stdnse.format_output(false, "invalid or unsafe target specification")
  end

  local sock_path = stdnse.get_script_args("qaudit.sock") or DEFAULT_SOCK
  local bin_path = stdnse.get_script_args("qaudit.bin") or DEFAULT_BIN
  local policies = split_policies(stdnse.get_script_args("qaudit.policies"))
  local offline_arg = stdnse.get_script_args("qaudit.offline")
  local offline = (offline_arg == "true" or offline_arg == "1")

  local res, sock_err = query_unix_socket(sock_path, scheme_target, port_num, policies, offline)
  if res then
    return format_scan_result(res, "unix:" .. sock_path)
  end

  local cli_res, cli_err = query_cli_fallback(bin_path, host_port, scheme_target, policies, offline)
  if cli_res then
    return format_scan_result(cli_res, "cli:" .. bin_path)
  end

  stdnse.debug1("qaudit.nse failed: socket=(%s) cli=(%s)", tostring(sock_err), tostring(cli_err))
  return nil
end
