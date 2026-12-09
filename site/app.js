(() => {
  'use strict';

  const announcer = document.getElementById('live-announcer');
  const announce = (msg) => {
    if (!announcer) return;
    announcer.textContent = '';
    setTimeout(() => {
      announcer.textContent = msg;
    }, 40);
  };

  // Helper to build DOM nodes safely via standard DOM APIs
  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  // 1. Header scroll state & mobile drawer link closing
  const header = document.getElementById('site-header');
  const syncHeaderScroll = () => {
    if (!header) return;
    header.classList.toggle('is-scrolled', window.scrollY > 24);
  };
  window.addEventListener('scroll', syncHeaderScroll, { passive: true });
  syncHeaderScroll();

  const mobileDrawer = document.getElementById('mobile-nav-drawer');
  if (mobileDrawer) {
    mobileDrawer.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => {
        if (typeof mobileDrawer.hidePopover === 'function') {
          try {
            mobileDrawer.hidePopover();
          } catch (_) {
            // Ignore if already closed
          }
        }
      });
    });
  }

  // Fallback for browsers without <dialog closedby="any">
  const detailDialog = document.getElementById('detail-dialog');
  const dialogTitle = document.getElementById('dialog-title');
  const dialogBody = document.getElementById('dialog-body');

  if (detailDialog && !('closedBy' in HTMLDialogElement.prototype)) {
    const isOutside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    detailDialog.addEventListener('pointerdown', (e) => {
      pressedOutside = isOutside(e, detailDialog);
    });
    detailDialog.addEventListener('pointerup', (e) => {
      if (pressedOutside && isOutside(e, detailDialog)) {
        detailDialog.close();
      }
    });
  }

  const openInspectorDialog = (titleText, buildBodyFn) => {
    if (!detailDialog || !dialogTitle || !dialogBody) return;
    dialogTitle.textContent = titleText;
    dialogBody.replaceChildren(buildBodyFn());
    detailDialog.showModal();
  };

  // Clipboard helper
  const copyText = async (text, triggerBtn, label) => {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.className = 'visually-hidden';
        document.body.append(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      const prev = triggerBtn.textContent;
      triggerBtn.textContent = 'Copied';
      announce(label + ' copied to clipboard');
      setTimeout(() => {
        triggerBtn.textContent = prev;
      }, 1600);
    } catch (_) {
      announce('Clipboard write unavailable');
    }
  };

  // 2. Interactive Live CLI Command & Output Workbench
  const PROTO_PROFILES = {
    'tls://': {
      target: 'tls://edge.example.com:443',
      port: 443,
      protoLabel: 'TLS 1.3',
      kem: 'X25519MLKEM768 (0x11EC)',
      oid: '1.3.6.1.4.1.22554.5.7.1',
      sig: 'ECDSA-P384',
      rule: 'PASS (PQ/T Hybrid)',
      severity: 'INFO',
      cve: 'none',
      note: 'RFC 10024 0x11EC negotiated; RFC 8446 DOWNGRD\\x01 verified',
    },
    'quic://': {
      target: 'quic://quic.example.com:443',
      port: 443,
      protoLabel: 'QUIC v2 (0x6b3343cf)',
      kem: 'X25519MLKEM768 (0x11EC)',
      oid: '1.3.6.1.4.1.22554.5.7.1',
      sig: 'ECDSA-P256',
      rule: 'QUIC_V2_CRYPTO_REASSEMBLED',
      severity: 'INFO',
      cve: 'none',
      note: 'Parallel v1/v2 Initial; 4-fragment CRYPTO reassembly clean',
    },
    'ssh://': {
      target: 'ssh://bastion.example.com:22',
      port: 22,
      protoLabel: 'SSH-2.0',
      kem: 'mlkem768x25519-sha256',
      oid: '1.3.6.1.5.5.7.6.38',
      sig: 'ssh-ed25519',
      rule: 'SSH_EXT_INFO_WEAK_USER_AUTH',
      severity: 'MEDIUM',
      cve: 'CVE-2023-48795 (mitigated via kex-strict)',
      note: 'Pre-auth RFC 8308 SSH_MSG_EXT_INFO read; zero ssh-userauth sent',
    },
    'ikev2://': {
      target: 'ikev2://vpn.example.com:500',
      port: 500,
      protoLabel: 'IKEv2 RFC 9370',
      kem: 'ML-KEM-1024 + ECP-384',
      oid: '2.16.840.1.101.3.4.4.3',
      sig: 'RSA-PSS-3072',
      rule: 'IKEV2_RFC9370_INTERMEDIATE_OK',
      severity: 'INFO',
      cve: 'none',
      note: 'IKE_SA_INIT + IKE_INTERMEDIATE hybrid key exchange verified',
    },
    'https://': {
      target: 'https://app.example.com:443',
      port: 443,
      protoLabel: 'HTTPS + HSTS/ALPN',
      kem: 'X25519MLKEM768 (0x11EC)',
      oid: '1.3.6.1.4.1.22554.5.7.1',
      sig: 'ECDSA-P256',
      rule: 'CABF-SC081-VALIDITY',
      severity: 'HIGH',
      cve: 'none',
      note: 'Leaf 240d > 200d SC-081v3 limit; ZLint v3 + AIA + CT checked',
    },
    'mssql://': {
      target: 'mssql://sql.example.com:1433',
      port: 1433,
      protoLabel: 'MSSQL TDS 8.0',
      kem: 'X25519 (classical)',
      oid: '1.3.101.110',
      sig: 'RSA-2048',
      rule: 'NIST-IR8547-KEM',
      severity: 'MEDIUM',
      cve: 'none',
      note: 'Strict TDS 8.0 ALPN tds/8.0 pre-login TLS 1.3; lacks PQC KEM',
    },
    'mongodb://': {
      target: 'mongodb://mongo.example.com:27017',
      port: 27017,
      protoLabel: 'MongoDB Wire TLS',
      kem: 'X25519MLKEM768 (0x11EC)',
      oid: '1.3.6.1.4.1.22554.5.7.1',
      sig: 'ECDSA-P384',
      rule: 'CHROME-P256-CA',
      severity: 'HIGH',
      cve: 'none',
      note: 'OP_MSG hello + TLS 1.3 handshake; P-256 Sub-CA flagged',
    },
    'ovpn://': {
      target: 'ovpn://gateway.example.com:1194',
      port: 1194,
      protoLabel: 'OpenVPN Control Channel',
      kem: 'ECDH-P256',
      oid: '1.2.840.10045.3.1.7',
      sig: 'RSA-2048',
      rule: 'CNSA2-MLKEM-1024',
      severity: 'HIGH',
      cve: 'none',
      note: 'P_CONTROL_HARD_RESET_CLIENT_V2 TLS control frame probed',
    },
    starttls: {
      target: 'smtp.example.com:25 --starttls smtp',
      port: 25,
      protoLabel: 'SMTP STARTTLS',
      kem: 'X25519 (classical)',
      oid: '1.3.101.110',
      sig: 'ECDSA-P256',
      rule: 'CABF-SC085-DNSSEC',
      severity: 'HIGH',
      cve: 'none',
      note: 'EHLO -> STARTTLS upgrade; DANE TLSA 3 1 1 + DNSSEC validated',
    },
  };

  const FORMAT_CAPTIONS = {
    table: 'CLI Table & Compliance Summary',
    cbom17: 'ECMA-424 2nd Ed. / CycloneDX v1.7 CBOM',
    sarif: 'OASIS SARIF v2.1.0 Static/Wire Report',
    openvex: 'OpenVEX v0.2.0 Exploitability Document',
    ndjson: 'Streaming NDJSON ScanRecord',
  };

  const wbForm = document.getElementById('workbench-form');
  const cmdPreview = document.getElementById('cli-command-preview');
  const outputCaption = document.getElementById('output-format-caption');
  const outputAttrNote = document.getElementById('output-attribution-note');
  const outputCode = document.getElementById('cli-output-code');
  const copyCliBtn = document.getElementById('copy-cli-btn');

  let currentCliCommand = '';

  const getWorkbenchState = () => {
    if (!wbForm) return null;
    const protocol = wbForm.querySelector('input[name="protocol"]:checked')?.value || 'tls://';
    const policies = Array.from(wbForm.querySelectorAll('input[name="policy"]:checked')).map((i) => i.value);
    const flags = Array.from(wbForm.querySelectorAll('input[name="deltaflag"]:checked')).map((i) => i.value);
    const format = wbForm.querySelector('input[name="format"]:checked')?.value || 'table';
    return { protocol, policies, flags, format };
  };

  const renderCommandTokens = (state) => {
    if (!cmdPreview) return;
    const p = PROTO_PROFILES[state.protocol];
    const policyStr = state.policies.length ? state.policies.join(',') : 'cabf-2026';

    const frag = document.createDocumentFragment();
    const push = (cls, text) => {
      if (cls) {
        frag.append(el('span', cls, text));
      } else {
        frag.append(document.createTextNode(text));
      }
    };

    push('tok-bin', 'qaudit');
    push(null, ' ');
    push('tok-sub', 'scan');
    push(null, ' ');
    push('tok-tgt', p.target);
    push(null, ' ');
    push('tok-flag', '--policy');
    push(null, ' ');
    push('tok-val', policyStr);
    for (const f of state.flags) {
      push(null, ' ');
      push('tok-flag', f);
    }
    push(null, ' ');
    push('tok-flag', '--format');
    push(null, ' ');
    push('tok-val', state.format);
    if (state.format === 'cbom17') {
      push(null, ' ');
      push('tok-flag', '--tlp');
      push(null, ' ');
      push('tok-val', 'GREEN');
    }

    cmdPreview.replaceChildren(frag);
    currentCliCommand = cmdPreview.textContent || '';
  };

  const renderSimulatedOutput = (state) => {
    if (!outputCode || !outputCaption || !outputAttrNote) return;
    const p = PROTO_PROFILES[state.protocol];
    const policies = state.policies.length ? state.policies : ['cabf-2026'];
    const offline = state.flags.includes('--offline');
    const discover = state.flags.includes('--discover');
    const chaos = state.flags.includes('--quic-chaos-probe');
    const proxyV2 = state.flags.includes('--send-proxy-v2');
    const aiaChase = state.flags.includes('--aia-chase');

    outputCaption.textContent = FORMAT_CAPTIONS[state.format] || 'Output';
    outputAttrNote.textContent = offline
      ? 'Offline mode: zero remote RDAP/DNS/EPSS/MMDB lookups'
      : 'Wave 0c RDAP + IPinfo + FIRST.org EPSS active';

    const extraNotes = [];
    if (discover) extraNotes.push('Opt-in --discover curated TCP/UDP probes (excludes WireGuard UDP/51820)');
    if (proxyV2) extraNotes.push('PROXY v2 header prepended (28B/52B zero-alloc)');
    if (chaos) extraNotes.push('QUIC ChaosProbe 3-chunk CRYPTO split sent');
    if (aiaChase) extraNotes.push('AIA caIssuers fetched via SSRF ScopePolicy');

    const attrLines = offline
      ? ''
      : '\nIP address data powered by IPinfo (https://ipinfo.io)\nExploitability data includes EPSS scores by FIRST.org: see https://www.first.org/epss';

    let text = '';
    if (state.format === 'table') {
      text = [
        'TARGET                          PROTO                KEM / GROUP                  POLICIES                       STATUS',
        `${p.target.padEnd(31, ' ')} ${p.protoLabel.padEnd(20, ' ')} ${p.kem.padEnd(28, ' ')} ${policies.slice(0, 2).join(',').padEnd(30, ' ')} ${p.severity}`,
        '',
        `Rule Match : ${p.rule}`,
        `Wire Note  : ${p.note}${extraNotes.length ? ' | ' + extraNotes.join('; ') : ''}`,
        `Latency    : 142ms total (Wave 1: 61ms, Wave 2: 81ms) | 0 allocs/op hot wire`,
        `Runtime    : Go 1.27.5 | FIPS 140-3 compatible | SetMultipathTCP(false)`,
      ].join('\n') + attrLines;
    } else if (state.format === 'cbom17') {
      const cbom = {
        $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
        bomFormat: 'CycloneDX',
        specVersion: '1.7',
        serialNumber: 'urn:uuid:7c64b01e-2026-4d72-9b14-qauditcbom17',
        version: 1,
        metadata: {
          timestamp: '2026-12-09T09:30:00Z',
          tools: { components: [{ type: 'application', name: 'qaudit', version: '2026.12.0' }] },
          distributionConstraints: { tlp: 'GREEN' },
        },
        components: [
          {
            type: 'cryptographic-asset',
            name: p.kem,
            'bom-ref': 'crypto:kem:' + p.oid,
            cryptoProperties: {
              assetType: 'algorithm',
              oid: p.oid,
              algorithmProperties: {
                primitive: 'kem',
                executionEnvironment: 'network-wire',
                nistQuantumSecurityLevel: p.kem.includes('MLKEM') || p.kem.includes('ML-KEM') ? 3 : 0,
              },
            },
          },
          {
            type: 'cryptographic-asset',
            name: p.sig,
            'bom-ref': 'crypto:sig:leaf',
            cryptoProperties: {
              assetType: 'certificate',
              certificateProperties: {
                signatureAlgorithmRef: p.sig,
                policiesEvaluated: policies,
              },
            },
          },
        ],
      };
      text = JSON.stringify(cbom, null, 2);
    } else if (state.format === 'sarif') {
      const sarif = {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'qaudit',
                informationUri: 'https://github.com/gofastercloud/qaudit',
                rules: [{ id: p.rule, shortDescription: { text: p.note } }],
              },
            },
            results: [
              {
                ruleId: p.rule,
                level: p.severity === 'HIGH' || p.severity === 'CRITICAL' ? 'error' : 'warning',
                message: { text: `${p.protoLabel} on ${p.target}: ${p.note}` },
                locations: [{ physicalLocation: { artifactLocation: { uri: p.target } } }],
              },
            ],
          },
        ],
      };
      text = JSON.stringify(sarif, null, 2);
    } else if (state.format === 'openvex') {
      const vex = {
        '@context': 'https://openvex.dev/ns/v0.2.0',
        '@id': 'https://gofastercloud.github.io/qaudit/vex/2026-12',
        author: 'qaudit 2026.12.0',
        timestamp: '2026-12-09T09:30:00Z',
        version: 1,
        statements: [
          {
            vulnerability: { name: p.cve === 'none' ? 'CVE-2026-2673' : p.cve },
            products: [{ '@id': p.target }],
            status: p.cve === 'none' ? 'not_affected' : 'affected',
            justification: p.cve === 'none' ? 'vulnerable_code_not_in_execute_path' : undefined,
            impact_statement: p.note,
          },
        ],
      };
      text = JSON.stringify(vex, null, 2);
    } else {
      const record = {
        scan_id: 'qaudit-1796808600-1',
        target: p.target,
        protocol: p.protoLabel,
        key_exchange: p.kem,
        policies,
        findings: [{ rule_id: p.rule, severity: p.severity, note: p.note }],
        flags: state.flags,
        fips_enforced: true,
        elapsed_ms: 142,
      };
      text = JSON.stringify(record) + '\n';
    }

    outputCode.textContent = text;
  };

  const refreshWorkbench = () => {
    const state = getWorkbenchState();
    if (!state) return;
    renderCommandTokens(state);
    renderSimulatedOutput(state);
  };

  if (wbForm) {
    wbForm.addEventListener('change', refreshWorkbench);
    refreshWorkbench();
  }

  if (copyCliBtn) {
    copyCliBtn.addEventListener('click', () => copyText(currentCliCommand, copyCliBtn, 'CLI command'));
  }

  // 3. Interactive 2-Wave RTT Collapse & Wire Dissector
  const WIRE_PROBES = {
    x25519mlkem: {
      heading: 'RFC 10024 X25519MLKEM768 (0x11EC) & Draft Kyber Detection',
      summary: 'Template-patched ClientHello places a 1120B ML-KEM-768 encapsulation key concatenated with 32B X25519 share (total 1216B key_share) inside extension 0x0033 with zero heap allocations.',
      wave: 'Wave 1 Primary Wire Probe (pkg/probers/tlsraw/template.go)',
      trigger: 'Flags OBSOLETE_DRAFT_KYBER_ONLY if 0x6399 negotiates without RFC 10024 0x11EC, or checks SecP384r1MLKEM1024 (0x11ED) for CNSA 2.0.',
      remediation: 'Enable RFC 10024 codepoints 0x11EC / 0x11ED on OpenSSL 3.5+, BoringSSL, or Go 1.24+ TLS terminators.',
      bytes: [
        { offset: 'Record +0x00', hex: '16 03 01 05 90', meaning: 'TLS Record Handshake, ClientHello ~1424B' },
        { offset: 'Ext 0x000A', hex: '00 0A 00 08 11 EC 11 ED 00 1D', meaning: 'supported_groups: X25519MLKEM768, SecP384r1MLKEM1024, X25519' },
        { offset: 'Ext 0x0033', hex: '00 33 04 C8 11 EC 04 C0 [1216B]', meaning: 'key_share: 0x11EC (1184B ML-KEM-768 ek + 32B X25519)' },
        { offset: 'Legacy Check', hex: '63 99', meaning: 'Obsolete X25519Kyber768Draft00 probe group' },
      ],
    },
    cve2673: {
      heading: 'OpenSSL CVE-2026-2673 HRR Tuple Downgrade Probe',
      summary: 'TemplateHRRDeferredPQC advertises supported_groups=[0x11EC, 0x11EB, 0x001D] while supplying only a 32-byte 0x001D key_share to test whether the server emits HelloRetryRequest for PQC or silently downgrades.',
      wave: 'Wave 2 Conditional Delta Probe (pkg/probers/tlsraw/hrr_cve2673.go)',
      trigger: 'TLS13_HRR_PQC_TUPLE_DOWNGRADE (CVE-2026-2673) fires when Wave 1 negotiated 0x11EC yet Wave 2 selects 0x001D directly without HRR.',
      remediation: 'Upgrade OpenSSL / TLS stack and verify HRR group tuple selection honors server preference for hybrid PQC groups.',
      bytes: [
        { offset: 'supported_groups', hex: '11 EC 11 EB 00 1D', meaning: 'Offers X25519MLKEM768, SecP256r1MLKEM768, X25519' },
        { offset: 'key_share', hex: '00 1D 00 20 [32B]', meaning: 'Deferred PQC share: sends only classical X25519 share' },
        { offset: 'Expected SH', hex: 'CF 21 AD 74 E5 9A ...', meaning: 'RFC 8446 HelloRetryRequest magic random asking for 0x11EC' },
        { offset: 'Vuln SH', hex: '00 33 00 24 00 1D 00 20', meaning: 'Direct ServerHello 0x001D without HRR triggers CVE-2026-2673' },
      ],
    },
    mldsa0032: {
      heading: 'DPI ML-DSA Extension 0x0032 Middlebox Reset (go#82536)',
      summary: 'Baseline ClientHello templates strictly omit ML-DSA codepoints from signature_algorithms_cert (0x0032). Wave 2 sends a size-matched probe injecting 0x0904..0x0906 to isolate stateful DPI TCP RSTs.',
      wave: 'Wave 2 Conditional Delta Probe (pkg/probers/tlsraw/mldsa_ext50.go)',
      trigger: 'MIDDLEBOX_MLDSA_SIGALGS_CERT_DROP fires when classical sized ClientHello succeeds while 0x0032 + ML-DSA triggers TCP RST/timeout.',
      remediation: 'Update inline firewall / TLS DPI signature parsers to allow RFC 9881 ML-DSA SignatureScheme values inside extension 0x0032.',
      bytes: [
        { offset: 'Ext ID', hex: '00 32', meaning: 'signature_algorithms_cert extension' },
        { offset: 'ML-DSA-44', hex: '09 04', meaning: 'mldsa44 SignatureScheme codepoint' },
        { offset: 'ML-DSA-65', hex: '09 05', meaning: 'mldsa65 SignatureScheme codepoint' },
        { offset: 'ML-DSA-87', hex: '09 06', meaning: 'mldsa87 SignatureScheme codepoint (CNSA 2.0 / ASD)' },
      ],
    },
    downgrd: {
      heading: 'RFC 8446 Section 4.1.3 DOWNGRD\\x01 Sentinel Check',
      summary: 'Compares primary TLS 1.3 results against a TLS 1.2 probe inspecting ServerHello.random[24:32] for the mandatory 8-byte downgrade protection sentinel.',
      wave: 'Wave 2 Downgrade Verification (pkg/probers/tlsraw/downgrd.go)',
      trigger: 'Emits TLS13_MISSING_DOWNGRADE_SENTINEL when TLS 1.3 works without sentinel, or active middlebox stripping when TLS 1.3 fails yet TLS 1.2 returns DOWNGRD\\x01.',
      remediation: 'Enable RFC 8446 Section 4.1.3 downgrade canary bytes in TLS 1.2 responders and inspect middleboxes stripping TLS 1.3 supported_versions.',
      bytes: [
        { offset: 'SH.random[24:32]', hex: '44 4F 57 4E 47 52 44 01', meaning: 'ASCII "DOWNGRD\\x01" for TLS 1.2 downgrade protection' },
        { offset: 'TLS <=1.1', hex: '44 4F 57 4E 47 52 44 00', meaning: 'ASCII "DOWNGRD\\x00" for TLS 1.1 or lower' },
        { offset: 'Detect Rule A', hex: 'TLS13=ok & Sentinel=none', meaning: 'Server omits mandatory RFC 8446 sentinel' },
        { offset: 'Detect Rule B', hex: 'TLS13=fail & Sentinel=1', meaning: 'Upstream server supports TLS 1.3; middlebox stripped it' },
      ],
    },
    quicv2: {
      heading: 'RFC 9369 QUIC v2 (0x6b3343cf) & ChaosProbe',
      summary: 'Probes QUIC v1 (0x00000001) and QUIC v2 (0x6b3343cf) Initials concurrently. Optional --quic-chaos-probe splits ClientHello CRYPTO across 3 out-of-order frames interleaved with PING (0x01) and PADDING (0x00).',
      wave: 'Wave 1 Parallel + Wave 2 ChaosProbe (pkg/probers/quicdtls/quicv2.go)',
      trigger: 'IntervalReassembler stitches shuffled server CRYPTO datagrams; ChaosProbeDropped flags middleboxes ossifying QUIC Initial frame ordering.',
      remediation: 'Verify UDP load balancers and QUIC proxies preserve multi-frame Initial CRYPTO reassembly and RFC 9369 Initial packet type bits (0b01).',
      bytes: [
        { offset: 'Header +0x00', hex: 'D3 6B 33 43 CF', meaning: 'RFC 9369 QUIC v2 Long Header Initial (type 0b01)' },
        { offset: 'HKDF Salt', hex: '0D ED E3 DE ... BD 2E D9', meaning: 'RFC 9369 Section 3.1 QUIC v2 20-byte Initial Salt' },
        { offset: 'HKDF Labels', hex: 'quicv2 key / iv / hp', meaning: 'Server Initial decryption inside scoped fips140.WithoutEnforcement' },
        { offset: 'Chaos Frames', hex: '06 [frag2] 01 06 [frag0] 00', meaning: 'Out-of-order CRYPTO (0x06) + PING (0x01) + PADDING (0x00)' },
      ],
    },
    sshextinfo: {
      heading: 'RFC 8308 Pre-Auth SSH_MSG_EXT_INFO (Msg 7)',
      summary: 'Completes curve25519-sha256 key exchange and SSH_MSG_NEWKEYS, decrypts encrypted SSH_MSG_EXT_INFO within a 250ms budget to audit server-sig-algs, and terminates strictly BEFORE SSH_MSG_SERVICE_REQUEST("ssh-userauth").',
      wave: 'Wave 2 Non-Authenticating SSH Inspection (pkg/probers/sshraw/ext_info.go)',
      trigger: 'Flags SSH_EXT_INFO_WEAK_USER_AUTH (e.g. ssh-rsa / ssh-dss) and detects PQC user-auth algorithms (ssh-mldsa44-ed25519) without any auth packet.',
      remediation: 'Remove ssh-rsa from PubkeyAcceptedAlgorithms in sshd_config and verify kex-strict-s-v00@openssh.com for Terrapin (CVE-2023-48795).',
      bytes: [
        { offset: 'Msg 30 -> 31', hex: '1E [qC] -> 1F [kS,qS,sig]', meaning: 'curve25519-sha256 ephemeral ECDH exchange' },
        { offset: 'Msg 21', hex: '15 (SSH_MSG_NEWKEYS)', meaning: 'Activates AES-256-GCM S2C cipher keys' },
        { offset: 'Msg 7 (Enc)', hex: '07 [server-sig-algs]', meaning: 'RFC 8308 SSH_MSG_EXT_INFO parsed inside 250ms deadline' },
        { offset: 'Hard Boundary', hex: 'NO Msg 5 (ssh-userauth)', meaning: 'Socket closes cleanly prior to any authentication request' },
      ],
    },
    proxyv2: {
      heading: '28B/52B Zero-Alloc HAProxy PROXY Protocol v2',
      summary: 'EncodeProxyV2 writes the 12-byte binary signature, command/family byte, IPv4 (28B) or IPv6 (52B) 4-tuple, and optional PP2_TYPE_AUTHORITY (0x02) SNI TLV into caller scratch with zero heap allocations, coalesced on the first outbound write.',
      wave: 'Transport Dialer Coalescing (pkg/transport/proxyproto.go)',
      trigger: 'Activated via --send-proxy-v2 or --send-proxy-v2-local to audit backend origin pools sitting behind PROXY-v2-gated load balancers.',
      remediation: 'Restrict PROXY v2 ingress to trusted proxy CIDRs so unauthenticated clients cannot spoof source metadata.',
      bytes: [
        { offset: 'Sig +0x00..0B', hex: '0D 0A 0D 0A 00 0D 0A 51 55 49 54 0A', meaning: '12-byte HAProxy binary v2 protocol signature' },
        { offset: 'Cmd/Fam +0x0C', hex: '21 11 (TCP4) | 21 21 (TCP6)', meaning: 'PROXY (0x21) or LOCAL (0x20) + AF_INET/AF_INET6 stream' },
        { offset: 'Header Size', hex: '28B (IPv4) | 52B (IPv6)', meaning: 'Fixed 16B header + 12B IPv4 or 36B IPv6 tuple' },
        { offset: 'TLV +0x02', hex: '02 [len16] [authoritySNI]', meaning: 'Optional PP2_TYPE_AUTHORITY SNI TLV coalesced with ClientHello' },
      ],
    },
  };

  const wireTablist = document.querySelector('.wire-tablist');
  const wireTabs = wireTablist ? Array.from(wireTablist.querySelectorAll('[role="tab"]')) : [];
  const wirePanel = document.getElementById('wire-panel-active');
  const wireHeading = document.getElementById('wire-probe-heading');
  const wireSummary = document.getElementById('wire-probe-summary');
  const wireBytesGrid = document.getElementById('wire-bytes-grid');
  const wireFacts = document.getElementById('wire-facts');
  const openPacketDialogBtn = document.getElementById('open-packet-dialog-btn');
  let activeProbeKey = 'x25519mlkem';

  const renderWireProbe = (key) => {
    const data = WIRE_PROBES[key];
    if (!data || !wireHeading || !wireSummary || !wireBytesGrid || !wireFacts) return;
    activeProbeKey = key;

    wireHeading.textContent = data.heading;
    wireSummary.textContent = data.summary;

    const gridFrag = document.createDocumentFragment();
    for (const b of data.bytes) {
      const cell = el('div', 'wire-byte-cell');
      cell.append(
        el('span', 'wire-byte-offset', b.offset),
        el('code', 'wire-byte-hex', b.hex),
        el('span', 'wire-byte-meaning', b.meaning)
      );
      gridFrag.append(cell);
    }
    wireBytesGrid.replaceChildren(gridFrag);

    const factsFrag = document.createDocumentFragment();
    const addFact = (label, val) => {
      const wrap = el('div');
      wrap.append(el('dt', null, label), el('dd', null, val));
      factsFrag.append(wrap);
    };
    addFact('Execution wave & package', data.wave);
    addFact('Detection trigger', data.trigger);
    addFact('Recommended remediation', data.remediation);
    wireFacts.replaceChildren(factsFrag);
  };

  const selectWireTab = (tab, moveFocus = false) => {
    for (const t of wireTabs) {
      const selected = t === tab;
      t.setAttribute('aria-selected', selected ? 'true' : 'false');
      t.tabIndex = selected ? 0 : -1;
    }
    if (wirePanel) {
      wirePanel.setAttribute('aria-labelledby', tab.id);
    }
    renderWireProbe(tab.dataset.probe);
    if (moveFocus) {
      tab.focus();
      tab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  };

  if (wireTabs.length) {
    wireTabs.forEach((tab, idx) => {
      tab.tabIndex = idx === 0 ? 0 : -1;
      tab.addEventListener('click', () => selectWireTab(tab));
      tab.addEventListener('keydown', (e) => {
        let nextIdx = -1;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % wireTabs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + wireTabs.length) % wireTabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = wireTabs.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          selectWireTab(wireTabs[nextIdx], true);
        }
      });
    });
    renderWireProbe(activeProbeKey);
  }

  if (openPacketDialogBtn) {
    openPacketDialogBtn.addEventListener('click', () => {
      const data = WIRE_PROBES[activeProbeKey];
      if (!data) return;
      openInspectorDialog(data.heading, () => {
        const frag = document.createDocumentFragment();
        frag.append(el('p', null, data.summary));
        const pre = el('pre');
        pre.tabIndex = 0;
        const lines = data.bytes.map((b) => `${b.offset.padEnd(18, ' ')} | ${b.hex.padEnd(36, ' ')} | ${b.meaning}`);
        pre.append(el('code', null, lines.join('\n')));
        frag.append(pre);
        frag.append(el('p', null, 'Detection: ' + data.trigger));
        frag.append(el('p', null, 'Remediation: ' + data.remediation));
        return frag;
      });
    });
  }

  // 4. Interactive 2026-2035 Compliance & Migration Horizon
  const EPOCH_ORDER = ['all', '2026', '2027', '2029', '2030', '2031', '2035'];
  const EPOCH_LABELS = {
    all: 'All epochs (2026 - 2035)',
    2026: '2026: 200d validity cliff, SC-085v2 DNSSEC, SC-067v3 MPIC, ASD PQC filter',
    2027: '2027: 100d validity, Chrome v1.8 clientAuth prohibition, CNSA 2.0 acquisition',
    2029: '2029: 47d max leaf validity & 10d DCV reuse (CA/B SC-081v3)',
    2030: '2030: NIST HVA KEM, NSA CNSA 2.0, ASD ISM-2030 & NZISM sunsets',
    2031: '2031: NIST HVA sigs, CNSA 2.0 transition, UK NCSC & Canada ITSM.40.001',
    2035: '2035: Full classical disallowance across NIST IR 8547, UK NCSC & Canada SPIN',
  };

  const HORIZON_MILESTONES = [
    {
      epoch: '2026',
      date: '2026-03-15',
      profile: 'cabf-2026',
      title: 'CA/B Forum SC-081v3 (200d) & SC-085v2 DNSSEC',
      detail: 'Max TLS leaf validity drops from 398d to 200d. SC-085v2 mandates CAs block issuance/renewal on DNSSEC validation failure.',
      rule: 'CABF-SC081-VALIDITY / CABF-SC085-DNSSEC',
      severity: 'warning',
    },
    {
      epoch: '2026',
      date: '2026-06-15',
      profile: 'chrome-164',
      title: 'Chrome v1.8 Sub-CA clientAuth & P-256 CA Distrust',
      detail: 'WebPKI Subordinate CAs disclosed >= 2026-06-15 asserting id-kp-clientAuth trigger CRITICAL. Chrome 164 flags ECDSA P-256 Root/Sub-CA chains (no grandfathering).',
      rule: 'CHROME-P256-CA / CHROME-V18-SUBCA',
      severity: 'critical',
    },
    {
      epoch: '2026',
      date: '2026-12-03',
      profile: 'asd-ism-2030',
      title: 'ASD ISM Unapproved PQC Rejection',
      detail: 'Immediate CRITICAL rejection of unapproved PQC (SLH-DSA, LMS, XMSS) under ASD ISM-1917 / 1991 / 1995 / 1996 / 2073.',
      rule: 'ASD-ISM-UNAPPROVED-PQC',
      severity: 'critical',
    },
    {
      epoch: '2026',
      date: '2026-12-15',
      profile: 'cabf-2026',
      title: 'CA/B Forum SC-067v3 5-Perspective MPIC',
      detail: 'Mandatory 5-perspective Multi-Perspective Issuance Corroboration for DCV/CAA; flags prefixes lacking RPKI ROAs.',
      rule: 'CABF-SC067-RPKI-MPIC',
      severity: 'warning',
    },
    {
      epoch: '2027',
      date: '2027-01-01',
      profile: 'nsa-cnsa-2.0',
      title: 'NSA CNSA 2.0 Acquisition Gate',
      detail: 'NSS acquisitions require ML-KEM-1024 (SecP384r1MLKEM1024 0x11ED), ML-DSA-87, AES-256, and SHA-384+ floor.',
      rule: 'CNSA2-MLKEM-1024 / CNSA2-SYMMETRIC-STRENGTH',
      severity: 'warning',
    },
    {
      epoch: '2027',
      date: '2027-03-15',
      profile: 'chrome-164',
      title: 'Chrome v1.8 Leaf clientAuth & SC-081 100d + SC-098v2',
      detail: 'Publicly trusted TLS leaves issued >= 2027-03-15 with id-kp-clientAuth escalate to CRITICAL. SC-081v3 drops max validity to 100d; SC-098v2 enforces CAA accounturi.',
      rule: 'CHROME-V18-LEAF-EKU / CABF-SC098-CAA-ACCOUNTURI',
      severity: 'critical',
    },
    {
      epoch: '2029',
      date: '2029-03-15',
      profile: 'cabf-2026',
      title: 'CA/B Forum SC-081v3 47d Validity & 10d DCV',
      detail: 'Final SC-081v3 validity cliff reduces leaf lifetimes to 47 days and SAN DCV reuse to 10 days, requiring automated ACME ARI (RFC 9773).',
      rule: 'CABF-SC081-47D / ACME-ARI-RFC9773',
      severity: 'critical',
    },
    {
      epoch: '2030',
      date: '2030-12-31',
      profile: 'asd-ism-2030',
      title: 'ASD ISM-2030, NZISM & CNSA 2.0 / NIST HVA KEM Sunset',
      detail: 'ASD ISM-2030 disallows ML-KEM-768, ML-DSA-44/65, classical RSA/ECDH/ECDSA, and SHA-256 (requires ML-KEM-1024 + ML-DSA-87). NIST HVA KEM deprecation & NZISM readiness gate.',
      rule: 'ASD-ISM-2030 / NZISM-PQC / NIST-IR8547-KEM',
      severity: 'critical',
    },
    {
      epoch: '2031',
      date: '2031-12-31',
      profile: 'nist-ir-8547',
      title: 'NIST HVA Signatures, CNSA 2.0 Transition & UK/CA Gate',
      detail: 'High-Value Asset signature migration deadline under NIST IR 8547 / OMB M-26-15; NSA CNSA 2.0 full transition; UK NCSC & Canada CCCS ITSM.40.001 Priority 1 milestone.',
      rule: 'NIST-IR8547-SIG / UK-NCSC-2031 / CA-ITSM-40-001',
      severity: 'warning',
    },
    {
      epoch: '2035',
      date: '2035-12-31',
      profile: 'uk-ncsc-2035',
      title: '2035 Full Classical Disallowance (Five Eyes PQC)',
      detail: 'Complete disallowance of classical-only key agreement and signatures across NIST IR 8547, UK NCSC 2035, and Canada ITSM.40.001. PQ/T hybrids (0x11EC) remain allowed under NIST.',
      rule: 'NIST-IR8547 / UK-NCSC-2035 / CANADA-ITSM-40-001',
      severity: 'pass',
    },
  ];

  const epochRange = document.getElementById('epoch-range');
  const epochActiveLabel = document.getElementById('epoch-active-label');
  const epochRadios = Array.from(document.querySelectorAll('input[name="epoch"]'));
  const horizonGrid = document.getElementById('horizon-cards-grid');

  const renderHorizon = (selectedEpoch) => {
    if (!horizonGrid) return;
    const frag = document.createDocumentFragment();
    for (const m of HORIZON_MILESTONES) {
      const matches = selectedEpoch === 'all' || m.epoch === selectedEpoch;
      const card = el('article', 'horizon-card' + (matches ? '' : ' is-dimmed'));
      card.dataset.severity = m.severity;

      const head = el('div', 'horizon-card-head');
      head.append(el('code', null, m.profile), el('span', 'horizon-card-date', m.date));

      const body = el('div', 'horizon-card-body');
      body.append(el('h3', null, m.title), el('p', null, m.detail));

      const foot = el('div', 'horizon-card-foot');
      foot.append(el('span', null, m.rule), el('span', null, 'Epoch ' + m.epoch));

      card.append(head, body, foot);
      frag.append(card);
    }
    horizonGrid.replaceChildren(frag);
  };

  const syncEpochSelection = (epochValue) => {
    const idx = Math.max(0, EPOCH_ORDER.indexOf(epochValue));
    if (epochRange) epochRange.value = String(idx);
    if (epochActiveLabel) epochActiveLabel.textContent = EPOCH_LABELS[epochValue] || EPOCH_LABELS.all;
    for (const r of epochRadios) {
      r.checked = r.value === epochValue;
    }
    renderHorizon(epochValue);
  };

  if (epochRange) {
    epochRange.addEventListener('input', () => {
      const idx = Number(epochRange.value);
      syncEpochSelection(EPOCH_ORDER[idx] || 'all');
    });
  }

  epochRadios.forEach((r) => {
    r.addEventListener('change', () => {
      if (r.checked) syncEpochSelection(r.value);
    });
  });

  syncEpochSelection('all');

  // 5. 73-Persona qaudit-forge Ground-Truth Explorer
  const CORE_PERSONAS = [
    { index: 1, ip: '.1', name: 'modern-cnsa2', group: 'core', transport: 'TLS 1.3', sni: 'modern-cnsa2.forge.local', expected: ['PASS (P-384 + X25519MLKEM768)'], forbidden: ['TERRAPIN-CVE-2023-48795', 'OBSOLETE_DRAFT_KYBER_ONLY', 'MIDDLEBOX_PQC_CLIENTHELLO_DROP'], cves: [], summary: 'Clean TLS 1.3 P-384 leaf with RFC 10024 X25519MLKEM768 (0x11EC) key exchange.' },
    { index: 2, ip: '.2', name: 'browser-default-2026', group: 'core', transport: 'TLS 1.3', sni: 'browser-default-2026.forge.local', expected: ['PASS (30d WebPKI leaf)'], forbidden: ['CABF-SC081-VALIDITY', 'CHROME-P256-CA'], cves: [], summary: 'Compliant 30-day WebPKI leaf signed by P-384 CA with X25519MLKEM768.' },
    { index: 3, ip: '.3', name: 'webpki-2027-timebomb', group: 'core', transport: 'TLS 1.3', sni: 'webpki-2027-timebomb.forge.local', expected: ['CABF-SC081-VALIDITY', 'CHROME-P256-CA'], forbidden: [], cves: [], summary: '250-day leaf (>200d cap) signed by ECDSA P-256 intermediate CA with id-kp-clientAuth EKU.' },
    { index: 4, ip: '.4', name: 'composite-rfc10073', group: 'core', transport: 'TLS 1.3', sni: 'composite-rfc10073.forge.local', expected: ['RFC 10073 Composite OID'], forbidden: [], cves: [], summary: 'TLS 1.3 responder serving valid leaf with Composite OID metadata.' },
    { index: 5, ip: '.5', name: 'obsolete-pq-debt', group: 'core', transport: 'TLS 1.3', sni: 'obsolete-pq-debt.forge.local', expected: ['OBSOLETE_DRAFT_KYBER_ONLY'], forbidden: [], cves: [], summary: 'Negotiates obsolete Draft Kyber (0x6399) while falling back to X25519 (0x001D) when offered 0x11EC.' },
    { index: 6, ip: '.6', name: 'middlebox-pmtud-hell', group: 'core', transport: 'TLS 1.2', sni: 'middlebox-pmtud-hell.forge.local', expected: ['MIDDLEBOX_PQC_CLIENTHELLO_DROP'], forbidden: [], cves: [], summary: 'Drops >1200B jumbo PQC ClientHello via TCP RST (SO_LINGER=0) while answering <=500B ClientHello.' },
    { index: 7, ip: '.7', name: 'ssh-vendor-terrapin', group: 'core', transport: 'SSH-2.0', sni: 'ssh-vendor-terrapin.forge.local', expected: ['TERRAPIN-CVE-2023-48795'], forbidden: [], cves: ['CVE-2023-48795'], summary: 'Debian OpenSSH 9.2p1 banner offering ChaCha20-Poly1305 without kex-strict-s-v00@openssh.com.' },
    { index: 8, ip: '.8', name: 'enterprise-protocols', group: 'core', transport: 'IKEv1 UDP', sni: 'ikev1.forge.local', expected: ['IKEV1-AGGRESSIVE-MODE'], forbidden: [], cves: [], summary: 'Legacy IKEv1 Aggressive Mode UDP responder triggering classical VPN exposure findings.' },
    { index: 9, ip: '.9', name: 'adversarial-tarpit', group: 'core', transport: 'TLS Raw', sni: 'adversarial-tarpit.forge.local', expected: ['ExpectNoPanic (bounded timeout)'], forbidden: [], cves: [], summary: 'Emits truncated/garbage TLS record bytes (0x16 03 03 00 05 99) to verify bounded zero-panic parser safety.' },
  ];

  const PERF_PERSONAS = Array.from({ length: 55 }, (_, i) => {
    const idx = 10 + i;
    return {
      index: idx,
      ip: `.${idx}`,
      name: `perf-bank-${idx}`,
      group: 'perf',
      transport: 'TLS 1.3',
      sni: `perf-bank-${idx}.forge.local`,
      expected: ['PASS (0x11EC fast responder)'],
      forbidden: ['OBSOLETE_DRAFT_KYBER_ONLY'],
      cves: [],
      summary: `CIDR throughput bank persona #${idx} answering raw TLS 1.3 X25519MLKEM768 (0x11EC) to benchmark 0-alloc concurrency.`,
    };
  });

  const DELTA_PERSONAS = [
    { index: 65, ip: '.65', name: 'delta-cve2673-ext50', group: 'delta', transport: 'TLS 1.3', sni: 'delta65.forge.local', expected: ['TLS13_HRR_PQC_TUPLE_DOWNGRADE', 'MIDDLEBOX_MLDSA_SIGALGS_CERT_DROP'], forbidden: [], cves: ['CVE-2026-2673'], summary: 'Answers 0x11EC on Wave 1, silently downgrades deferred HRR to 0x001D, and TCP-RSTs ClientHellos carrying ext 0x0032 + ML-DSA (0x0904).' },
    { index: 66, ip: '.66', name: 'delta-quicv2', group: 'delta', transport: 'QUIC v2', sni: 'delta66.forge.local', expected: ['QUIC_V2_REASSEMBLED'], forbidden: [], cves: [], summary: 'QUIC v2 (0x6b3343cf) responder emitting 4 shuffled CRYPTO chunks to verify out-of-order IntervalReassembler decoding.' },
    { index: 166, ip: '.166', name: 'delta-tls-missing-downgrd', group: 'delta', transport: 'TLS 1.2', sni: 'delta166.forge.local', expected: ['TLS13_MISSING_DOWNGRADE_SENTINEL'], forbidden: [], cves: [], summary: 'Paired TLS 1.2 responder stripping the mandatory RFC 8446 Section 4.1.3 DOWNGRD\\x01 downgrade protection sentinel.' },
    { index: 67, ip: '.67', name: 'delta-ssh-extinfo', group: 'delta', transport: 'SSH-2.0', sni: 'delta67.forge.local', expected: ['SSH_EXT_INFO_WEAK_USER_AUTH'], forbidden: [], cves: [], summary: 'OpenSSH 9.8p1 encrypted SSH_MSG_EXT_INFO advertising ssh-rsa + ssh-mldsa44-ed25519 while asserting zero ssh-userauth packets.' },
    { index: 68, ip: '.68', name: 'delta-proxyv2-aia', group: 'delta', transport: 'TLS + PROXYv2', sni: 'proxyv2.forge.local', expected: ['TLS_INCOMPLETE_CERT_CHAIN_WIRE'], forbidden: [], cves: [], summary: 'PROXY-v2-gated TLS listener serving an incomplete chain with SSRF-blocked AIA (169.254.169.254) and RPKI /16 maxLength:24 VRP.' },
    { index: 168, ip: '.168', name: 'delta-spiffe-svid', group: 'delta', transport: 'TLS 1.3', sni: 'spiffe.forge.local', expected: ['SPIFFE X.509-SVID'], forbidden: ['CABF-ZLINT-ERRORS (on SPIFFE)'], cves: [], summary: 'Paired SPIFFE workload X.509-SVID listener verifying non-WebPKI URI SAN handling without false WebPKI ZLint failures.' },
  ];

  const EXTENDED_PERSONAS = [
    { index: 69, ip: '.69', name: 'ext-starttls-smtp', group: 'extended', transport: 'SMTP STARTTLS', sni: 'smtp.forge.local', expected: ['CABF-SC081-VALIDITY', 'CHROME-P256-CA'], forbidden: [], cves: [], summary: 'Live non-authenticating SMTP server upgrading via STARTTLS to TLS 1.3 with a 250-day leaf chained to an ECDSA P-256 CA.' },
    { index: 70, ip: '.70', name: 'ext-dtls12-cookie', group: 'extended', transport: 'DTLS 1.2 UDP', sni: 'dtls12.forge.local', expected: ['DTLS 1.2 HelloVerifyRequest cookie exchange'], forbidden: [], cves: [], summary: 'UDP DTLS 1.2 responder enforcing HelloVerifyRequest cookie exchange before emitting a DTLS 1.2 ServerHello (0xC02F).' },
    { index: 71, ip: '.71', name: 'ext-legacy-tls10-cbc', group: 'extended', transport: 'TLS 1.0', sni: 'legacy-tls10.forge.local', expected: ['TLS-DEPRECATED-PROTOCOL-TLS10', 'TLS-WEAK-CIPHER-SUITES'], forbidden: [], cves: [], summary: 'Raw TLS responder negotiating deprecated TLS 1.0 (0x0301) with weak CBC cipher suite TLS_RSA_WITH_AES_128_CBC_SHA (0x002F).' },
  ];

  const ALL_PERSONAS = [...CORE_PERSONAS, ...PERF_PERSONAS, ...DELTA_PERSONAS, ...EXTENDED_PERSONAS];

  const personaSearchInput = document.getElementById('persona-search-input');
  const personaSearchForm = document.getElementById('persona-search-form');
  const personaGroupRadios = Array.from(document.querySelectorAll('input[name="pgroup"]'));
  const personaGrid = document.getElementById('persona-grid');
  const personaCountStatus = document.getElementById('persona-count-status');

  const renderPersonas = () => {
    if (!personaGrid || !personaCountStatus) return;
    const query = (personaSearchInput?.value || '').trim().toLowerCase();
    const group = personaGroupRadios.find((r) => r.checked)?.value || 'all';

    const filtered = ALL_PERSONAS.filter((p) => {
      if (group !== 'all' && p.group !== group) return false;
      if (!query) return true;
      const hay = [p.ip, p.name, p.transport, p.sni, p.summary, ...p.expected, ...p.cves].join(' ').toLowerCase();
      return hay.includes(query);
    });

    personaCountStatus.textContent = `Showing ${filtered.length} of ${ALL_PERSONAS.length} ground-truth personas`;

    const frag = document.createDocumentFragment();
    for (const p of filtered) {
      const btn = el('button', 'persona-card');
      btn.type = 'button';

      const top = el('div', 'persona-card-top');
      top.append(el('span', null, '10.254.0' + p.ip), el('span', null, p.transport));

      const name = el('div', 'persona-card-name', p.name);
      const meta = el('div', 'persona-card-meta', p.expected[0] || p.sni);

      btn.append(top, name, meta);
      btn.addEventListener('click', () => {
        openInspectorDialog(`Persona ${p.ip}: ${p.name}`, () => {
          const dfrag = document.createDocumentFragment();
          dfrag.append(el('p', null, p.summary));
          const pre = el('pre');
          pre.tabIndex = 0;
          const specObj = {
            index: p.index,
            name: p.name,
            forge_ip: '10.254.0' + p.ip,
            transport: p.transport,
            sni: p.sni,
            expected_rules: p.expected,
            forbidden_rules: p.forbidden,
            expected_cves: p.cves,
            oracle_manifest: 'Ed25519 signed TruthManifest (100% recall / 0% FP gate)',
          };
          pre.append(el('code', null, JSON.stringify(specObj, null, 2)));
          dfrag.append(pre);
          return dfrag;
        });
      });
      frag.append(btn);
    }
    personaGrid.replaceChildren(frag);
  };

  if (personaSearchForm) {
    personaSearchForm.addEventListener('submit', (e) => e.preventDefault());
  }
  if (personaSearchInput) {
    personaSearchInput.addEventListener('input', renderPersonas);
  }
  personaGroupRadios.forEach((r) => r.addEventListener('change', renderPersonas));
  renderPersonas();

  // Forge Runtime Mode Switcher
  const RUNTIME_MODES = {
    firecracker: {
      desc: 'Linux KVM microVM isolation via Firecracker v1.18 with MAP_PRIVATE CoW snapshots and tc netem WAN loss or PMTUD blackhole profiles.',
      cmd: 'qaudit-forge boot --sock /tmp/qaudit-forge.sock --kernel test/forge/vmlinux --rootfs test/forge/rootfs.ext4 --tap tap-forge0\nqaudit-forge netem --profile pmtud-blackhole\nqaudit-forge snapshot --sock /tmp/qaudit-forge.sock',
    },
    vfkit: {
      desc: 'macOS Apple Silicon virtualization backend using vfkit for isolated multi-persona verification.',
      cmd: 'qaudit-forge caps\nqaudit-forge boot --kernel test/forge/vmlinux --rootfs test/forge/rootfs.ext4',
    },
    loopback: {
      desc: 'Unprivileged loopback or IP_FREEBIND mode for local and CI verification across all 73 personas.',
      cmd: 'qaudit-forge verify --bind 127.0.0.1 --perf-bank 55 --json\nqaudit-forge serve --bind 127.0.0.1 --manifest build/manifest.truth.json',
    },
  };

  const runtimeRadios = Array.from(document.querySelectorAll('input[name="runtimemode"]'));
  const runtimeDesc = document.getElementById('runtime-mode-desc');
  const runtimeCmd = document.getElementById('runtime-mode-cmd');

  const syncRuntimeMode = () => {
    const mode = runtimeRadios.find((r) => r.checked)?.value || 'firecracker';
    const info = RUNTIME_MODES[mode];
    if (!info || !runtimeDesc || !runtimeCmd) return;
    runtimeDesc.textContent = info.desc;
    runtimeCmd.textContent = info.cmd;
  };
  runtimeRadios.forEach((r) => r.addEventListener('change', syncRuntimeMode));
  syncRuntimeMode();

  // External Integration Snippets Tabs
  const INTEGRATIONS = {
    nmap: {
      desc: 'Standalone Apache-2.0 Lua NSE script (integrations/nmap/qaudit.nse) querying /run/qaudit.sock via JSON-RPC 2.0 or falling back to qaudit scan --format json.',
      code: 'nmap -Pn -p 443,22,500 --script integrations/nmap/qaudit.nse target.example.com\n\n# Zero Nmap code or GPL headers bundled; queries /run/qaudit.sock per portrule',
    },
    burp: {
      desc: 'Java 21 Gradle Montoya extension (integrations/burpsuite) targeting net.portswigger.burp.extensions:montoya-api:2025.8 with passive ScanCheck and context menu delegation to qauditd.',
      code: 'cd integrations/burpsuite && ./gradlew shadowJar\n# Registers passive ScanCheck + context-menu action calling:\n# POST http://127.0.0.1:8443/api/v1/scans -> /cbom & /sarif',
    },
    msf: {
      desc: 'Standalone Go external Metasploit JSON-RPC 2.0 module (integrations/metasploit/qaudit_compliance.go) speaking describe, check, and run over stdin/stdout with zero exploitation.',
      code: 'make msf\nprintf \'{"jsonrpc":"2.0","id":1,"method":"describe","params":{}}\\n\' | ./build/msf_qaudit_compliance\n# Invokes pkg/engine + pkg/policy strictly non-authenticating',
    },
    ai: {
      desc: 'Optional multi-provider AI assistant (internal/ai) built into qaudit ui & qauditd: supports Anthropic, OpenAI, Gemini, AWS Bedrock, Antigravity, Claude Code, Codex, and locally-hosted Ollama (http://127.0.0.1:11434) & LM Studio (http://127.0.0.1:1234) for zero cloud telemetry, with OS keychain / AES-256-GCM local secret storage and <scan_context>-isolated SSE chat.',
      code: '# Inspect redacted AI provider settings (never returns raw secrets)\ncurl -s http://127.0.0.1:8080/api/v1/ai/settings\n\n# Stream scan-aware remediation guidance over SSE (cloud or local Ollama/LM Studio)\ncurl -N -X POST http://127.0.0.1:8080/api/v1/ai/chat \\\n  -H "Content-Type: application/json" \\\n  -d \'{"scan_id":"scan_123","messages":[{"role":"user","content":"Summarise PQC & HNDL blockers"}]}\'',
    },
    ffi: {
      desc: 'C-ABI shared library (cmd/libqaudit) exporting QAuditScanJSON and QAuditFree for native C, Rust, or Python consumers.',
      code: 'make ffi   # builds build/libqaudit.so + build/libqaudit.h\n// C consumer:\nchar *out = QAuditScanJSON("{\\"target\\":\\"example.com:443\\",\\"policies\\":[\\"cabf-2026\\"]}");\nprintf("%s\\n", out);\nQAuditFree(out);',
    },
  };

  const intTabs = Array.from(document.querySelectorAll('[data-integration]'));
  const intPanel = document.getElementById('integration-panel');
  const intDesc = document.getElementById('integration-desc');
  const intCode = document.getElementById('integration-code');

  const selectIntegrationTab = (tab, moveFocus = false) => {
    for (const t of intTabs) {
      const selected = t === tab;
      t.setAttribute('aria-selected', selected ? 'true' : 'false');
      t.tabIndex = selected ? 0 : -1;
    }
    const item = INTEGRATIONS[tab.dataset.integration];
    if (item && intPanel && intDesc && intCode) {
      intPanel.setAttribute('aria-labelledby', tab.id);
      intDesc.textContent = item.desc;
      intCode.textContent = item.code;
    }
    if (moveFocus) tab.focus();
  };

  if (intTabs.length) {
    intTabs.forEach((tab, idx) => {
      tab.tabIndex = idx === 0 ? 0 : -1;
      tab.addEventListener('click', () => selectIntegrationTab(tab));
      tab.addEventListener('keydown', (e) => {
        let nextIdx = -1;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % intTabs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + intTabs.length) % intTabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = intTabs.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          selectIntegrationTab(intTabs[nextIdx], true);
        }
      });
    });
    selectIntegrationTab(intTabs[0]);
  }

  // 6. Quickstart & Usage Code Copy Buttons
  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (target) {
        copyText(target.textContent || '', btn, btn.dataset.copyLabel || 'Command');
      }
    });
  });
})();
