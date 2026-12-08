package cloud.gofaster.qaudit;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.ScanCheck;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.StandardProtocolFamily;
import java.net.URI;
import java.net.UnixDomainSocketAddress;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Burp Suite Montoya API extension delegating passive host TLS/PQC/KEV compliance checks
 * and context-menu audits to qauditd HTTP REST (/api/v1/scans) or /run/qaudit.sock.
 */
public final class QAuditMontoyaExtension implements BurpExtension {

    private static final String DEFAULT_HTTP_BASE = "http://127.0.0.1:8080";
    private static final String DEFAULT_UNIX_SOCK = "/run/qaudit.sock";
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);

    private MontoyaApi api;
    private HttpClient httpClient;
    private String httpBaseUrl;
    private Path unixSockPath;
    private ExecutorService executor;
    private final ConcurrentHashMap<String, List<AuditIssue>> hostIssueCache = new ConcurrentHashMap<>();
    private final AtomicInteger rpcId = new AtomicInteger(1);

    @Override
    public void initialize(MontoyaApi montoyaApi) {
        this.api = montoyaApi;
        this.httpBaseUrl = resolveConfig("qaudit.http.url", "QAUDITD_URL", DEFAULT_HTTP_BASE).replaceAll("/+$", "");
        this.unixSockPath = Path.of(resolveConfig("qaudit.sock", "QAUDIT_SOCK", DEFAULT_UNIX_SOCK));
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .build();
        this.executor = Executors.newFixedThreadPool(2, r -> {
            Thread t = new Thread(r, "qaudit-montoya-worker");
            t.setDaemon(true);
            return t;
        });

        api.extension().setName("qaudit PQC & KEV Compliance");
        api.scanner().registerScanCheck(new QAuditPassiveScanCheck());
        api.userInterface().registerContextMenuItemsProvider(new QAuditContextMenuProvider());
        api.extension().registerUnloadingHandler(() -> executor.shutdownNow());

        api.logging().logToOutput("qaudit Montoya extension initialized (rest=" + httpBaseUrl + ", sock=" + unixSockPath + ")");
    }

    private static String resolveConfig(String sysProp, String envVar, String fallback) {
        String val = System.getProperty(sysProp);
        if (val != null && !val.isBlank()) {
            return val.trim();
        }
        val = System.getenv(envVar);
        if (val != null && !val.isBlank()) {
            return val.trim();
        }
        return fallback;
    }

    private final class QAuditPassiveScanCheck implements ScanCheck {
        @Override
        public AuditResult activeAudit(HttpRequestResponse baseRequestResponse, AuditInsertionPoint insertionPoint) {
            // Strictly non-exploitative compliance extension: no active fuzzing payloads.
            return AuditResult.auditResult();
        }

        @Override
        public AuditResult passiveAudit(HttpRequestResponse baseRequestResponse) {
            if (baseRequestResponse == null || baseRequestResponse.httpService() == null) {
                return AuditResult.auditResult();
            }
            HttpService svc = baseRequestResponse.httpService();
            if (!svc.secure()) {
                return AuditResult.auditResult();
            }
            String cacheKey = svc.host() + ":" + svc.port();
            List<AuditIssue> issues = hostIssueCache.computeIfAbsent(
                    cacheKey,
                    k -> queryAndBuildIssues(svc.host(), svc.port(), baseRequestResponse)
            );
            return issues.isEmpty() ? AuditResult.auditResult() : AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue newIssue, AuditIssue existingIssue) {
            if (newIssue.name().equals(existingIssue.name()) && newIssue.baseUrl().equals(existingIssue.baseUrl())) {
                return ConsolidationAction.KEEP_EXISTING;
            }
            return ConsolidationAction.KEEP_BOTH;
        }
    }

    private final class QAuditContextMenuProvider implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> selected = collectTargets(event);
            if (selected.isEmpty()) {
                return Collections.emptyList();
            }

            JMenuItem auditItem = new JMenuItem("qaudit: Audit PQC & KEV Compliance");
            auditItem.addActionListener(e -> runContextAudit(selected, false));

            JMenuItem rescanItem = new JMenuItem("qaudit: Force Re-Scan Target(s)");
            rescanItem.addActionListener(e -> runContextAudit(selected, true));

            return List.of(auditItem, rescanItem);
        }

        private List<HttpRequestResponse> collectTargets(ContextMenuEvent event) {
            List<HttpRequestResponse> items = new ArrayList<>();
            if (event.messageEditorRequestResponse().isPresent()) {
                items.add(event.messageEditorRequestResponse().get().requestResponse());
            } else if (!event.selectedRequestResponses().isEmpty()) {
                items.addAll(event.selectedRequestResponses());
            }
            return items;
        }
    }

    private void runContextAudit(List<HttpRequestResponse> items, boolean bypassCache) {
        Set<String> seenKeys = new LinkedHashSet<>();
        for (HttpRequestResponse item : items) {
            if (item == null || item.httpService() == null) {
                continue;
            }
            HttpService svc = item.httpService();
            String key = svc.host() + ":" + svc.port();
            if (!seenKeys.add(key)) {
                continue;
            }
            executor.submit(() -> {
                if (bypassCache) {
                    hostIssueCache.remove(key);
                }
                List<AuditIssue> issues = hostIssueCache.computeIfAbsent(
                        key,
                        k -> queryAndBuildIssues(svc.host(), svc.port(), item)
                );
                for (AuditIssue issue : issues) {
                    api.siteMap().add(issue);
                }
                api.logging().logToOutput("qaudit audited " + key + " -> " + issues.size() + " issue(s)");
            });
        }
    }

    private List<AuditIssue> queryAndBuildIssues(String host, int port, HttpRequestResponse evidence) {
        try {
            Map<String, Object> scanResult = queryHttpRest(host, port);
            if (scanResult == null) {
                scanResult = queryUnixSocket(host, port);
            }
            if (scanResult == null) {
                return Collections.emptyList();
            }
            return convertResultToIssues(host, port, scanResult, evidence);
        } catch (Exception ex) {
            api.logging().logToError("qaudit check failed for " + host + ":" + port + ": " + ex.getMessage());
            return Collections.emptyList();
        }
    }

    private Map<String, Object> queryHttpRest(String host, int port) {
        String payload = "{\"targets\":[" + jsonString(host) + "],\"ports\":[" + port + "]}";
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(httpBaseUrl + "/api/v1/scans"))
                .timeout(REQUEST_TIMEOUT)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                .build();
        try {
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                return null;
            }
            Object parsed = JsonMini.parse(resp.body());
            return extractFirstScanResult(parsed);
        } catch (Exception ignored) {
            return null;
        }
    }

    private Map<String, Object> queryUnixSocket(String host, int port) {
        if (!Files.exists(unixSockPath)) {
            return null;
        }
        String rpcReq = "{\"jsonrpc\":\"2.0\",\"id\":" + rpcId.getAndIncrement()
                + ",\"method\":\"scan\",\"params\":{\"targets\":[" + jsonString(host) + "],\"ports\":[" + port + "]}}\n";
        try (SocketChannel ch = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            ch.connect(UnixDomainSocketAddress.of(unixSockPath));
            Writer writer = new OutputStreamWriter(Channels.newOutputStream(ch), StandardCharsets.UTF_8);
            writer.write(rpcReq);
            writer.flush();

            BufferedReader reader = new BufferedReader(new InputStreamReader(Channels.newInputStream(ch), StandardCharsets.UTF_8));
            String line = reader.readLine();
            if (line == null || line.isBlank()) {
                return null;
            }
            Object parsed = JsonMini.parse(line);
            if (!(parsed instanceof Map<?, ?> map)) {
                return null;
            }
            return extractFirstScanResult(map.get("result"));
        } catch (IOException ignored) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> extractFirstScanResult(Object parsed) {
        if (parsed instanceof Map<?, ?> map) {
            Object results = map.get("results");
            if (results instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> first) {
                return (Map<String, Object>) first;
            }
            if (map.containsKey("scan_id") || map.containsKey("findings")) {
                return (Map<String, Object>) map;
            }
        } else if (parsed instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> first) {
            return (Map<String, Object>) first;
        }
        return null;
    }

    private static List<AuditIssue> convertResultToIssues(
            String host,
            int port,
            Map<String, Object> result,
            HttpRequestResponse evidence
    ) {
        List<AuditIssue> issues = new ArrayList<>();
        String baseUrl = (evidence != null && evidence.request() != null)
                ? evidence.request().url()
                : ("https://" + host + ":" + port + "/");

        Object findingsObj = result.get("findings");
        if (findingsObj instanceof List<?> findings) {
            for (Object item : findings) {
                if (!(item instanceof Map<?, ?> f)) {
                    continue;
                }
                String ruleId = str(f.get("rule_id"), "QAUDIT-FINDING");
                String policy = str(f.get("policy"), "pqc");
                String title = str(f.get("title"), ruleId);
                String desc = str(f.get("description"), "");
                String clause = str(f.get("clause"), "");
                String sunset = str(f.get("sunset_date"), "");
                String remediation = str(f.get("remediation"), "Review endpoint cryptographic configuration.");
                String ev = str(f.get("evidence"), "");
                AuditIssueSeverity sev = mapSeverity(str(f.get("severity"), "INFO"));

                StringBuilder detail = new StringBuilder();
                detail.append("<p><b>Policy:</b> ").append(escapeHtml(policy))
                        .append(" | <b>Rule:</b> ").append(escapeHtml(ruleId)).append("</p>");
                if (!desc.isEmpty()) {
                    detail.append("<p>").append(escapeHtml(desc)).append("</p>");
                }
                if (!clause.isEmpty() || !sunset.isEmpty()) {
                    detail.append("<p><b>Clause:</b> ").append(escapeHtml(clause))
                            .append(" | <b>Sunset:</b> ").append(escapeHtml(sunset)).append("</p>");
                }
                if (!ev.isEmpty()) {
                    detail.append("<p><b>Evidence:</b> <code>").append(escapeHtml(ev)).append("</code></p>");
                }

                issues.add(AuditIssue.auditIssue(
                        "qaudit [" + policy + "]: " + title,
                        detail.toString(),
                        "<p>" + escapeHtml(remediation) + "</p>",
                        baseUrl,
                        sev,
                        AuditIssueConfidence.FIRM,
                        "Detected by qaudit non-authenticating PQC & protocol compliance prober.",
                        null,
                        sev,
                        evidence
                ));
            }
        }

        Object vulnsObj = result.get("vulnerabilities");
        if (vulnsObj instanceof List<?> vulns) {
            for (Object item : vulns) {
                if (!(item instanceof Map<?, ?> v)) {
                    continue;
                }
                String cve = str(v.get("cve_id"), "CVE-UNKNOWN");
                String component = str(v.get("component_name"), "crypto-stack");
                String vexState = str(v.get("vex_state"), "under_investigation");
                Object kevObj = v.get("kev");
                boolean isKev = kevObj instanceof Map<?, ?>;

                AuditIssueSeverity sev = isKev ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM;
                StringBuilder detail = new StringBuilder();
                detail.append("<p><b>CVE:</b> ").append(escapeHtml(cve))
                        .append(" | <b>Component:</b> ").append(escapeHtml(component))
                        .append(" | <b>VEX:</b> ").append(escapeHtml(vexState)).append("</p>");
                String remediation = "Patch or mitigate affected cryptographic library component.";
                if (kevObj instanceof Map<?, ?> kev) {
                    String due = str(kev.get("due_date"), "");
                    String reqAction = str(kev.get("required_action"), remediation);
                    remediation = reqAction;
                    detail.append("<p><b>CISA KEV Due:</b> ").append(escapeHtml(due))
                            .append(" | <b>Ransomware:</b> ")
                            .append(escapeHtml(str(kev.get("known_ransomware_campaign_use"), "Unknown")))
                            .append("</p>");
                }

                issues.add(AuditIssue.auditIssue(
                        (isKev ? "qaudit [CISA KEV]: " : "qaudit [CVE]: ") + cve + " (" + component + ")",
                        detail.toString(),
                        "<p>" + escapeHtml(remediation) + "</p>",
                        baseUrl,
                        sev,
                        AuditIssueConfidence.TENTATIVE,
                        "Correlated zero-I/O against qauditd QDB vulnerability database.",
                        null,
                        sev,
                        evidence
                ));
            }
        }

        return issues;
    }

    private static AuditIssueSeverity mapSeverity(String sev) {
        if (sev == null) {
            return AuditIssueSeverity.INFORMATION;
        }
        return switch (sev.toUpperCase()) {
            case "CRITICAL", "HIGH" -> AuditIssueSeverity.HIGH;
            case "MEDIUM" -> AuditIssueSeverity.MEDIUM;
            case "LOW" -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
    }

    private static String str(Object o, String fallback) {
        return o == null ? fallback : String.valueOf(o);
    }

    private static String jsonString(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String escapeHtml(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    /**
     * Minimal zero-dependency RFC 8259 JSON parser for qaudit REST and JSON-RPC payloads.
     */
    private static final class JsonMini {
        private final String src;
        private int pos;

        private JsonMini(String src) {
            this.src = src;
        }

        static Object parse(String s) {
            if (s == null || s.isBlank()) {
                return null;
            }
            return new JsonMini(s).readValue();
        }

        private Object readValue() {
            skipWs();
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> readObject();
                case '[' -> readArray();
                case '"' -> readString();
                case 't', 'f' -> readBoolean();
                case 'n' -> readNull();
                default -> readNumber();
            };
        }

        private Map<String, Object> readObject() {
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < src.length() && src.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (pos < src.length()) {
                skipWs();
                String key = readString();
                skipWs();
                expect(':');
                Object val = readValue();
                map.put(key, val);
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') {
                    pos++;
                    continue;
                }
                expect('}');
                return map;
            }
            throw new IllegalArgumentException("Unterminated JSON object");
        }

        private List<Object> readArray() {
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < src.length() && src.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (pos < src.length()) {
                list.add(readValue());
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') {
                    pos++;
                    continue;
                }
                expect(']');
                return list;
            }
            throw new IllegalArgumentException("Unterminated JSON array");
        }

        private String readString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\' && pos < src.length()) {
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 <= src.length()) {
                                sb.append((char) Integer.parseInt(src.substring(pos, pos + 4), 16));
                                pos += 4;
                            }
                        }
                        default -> sb.append(esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Boolean readBoolean() {
            if (src.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (src.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            throw new IllegalArgumentException("Invalid JSON boolean");
        }

        private Object readNull() {
            if (src.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            throw new IllegalArgumentException("Invalid JSON null");
        }

        private Number readNumber() {
            int start = pos;
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E') {
                    pos++;
                } else {
                    break;
                }
            }
            String num = src.substring(start, pos);
            if (num.contains(".") || num.contains("e") || num.contains("E")) {
                return Double.parseDouble(num);
            }
            return Long.parseLong(num);
        }

        private void skipWs() {
            while (pos < src.length() && Character.isWhitespace(src.charAt(pos))) {
                pos++;
            }
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "' at pos " + pos);
            }
            pos++;
        }
    }
}
