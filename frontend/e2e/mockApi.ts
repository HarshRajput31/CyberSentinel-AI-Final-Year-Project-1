import type { Page, Route } from "@playwright/test";

export type Role = "admin" | "analyst" | "viewer";

const PERMISSIONS: Record<Role, string[]> = {
  admin: ["audit:read", "system:read", "users:read", "users:write"],
  analyst: ["system:read", "users:read"],
  viewer: ["system:read"],
};

// Intercepts all backend calls so auth / navigation / access-control e2e tests are
// deterministic and need no live API. Role drives /auth/me and token responses.
export async function mockApi(page: Page, role: Role): Promise<void> {
  const me = {
    id: "00000000-0000-0000-0000-000000000001",
    username: `${role}_e2e`,
    email: null,
    role,
    is_active: true,
    permissions: PERMISSIONS[role],
  };

  const json = (route: Route, body: unknown, status = 200) =>
    route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

  await page.route("**/healthz", (route) =>
    json(route, { status: "ok", version: "test", environment: "test" }),
  );

  await page.route("**/api/v1/**", async (route) => {
    const url = route.request().url();
    const method = route.request().method();

    if (url.includes("/auth/login") && method === "POST") {
      return json(route, {
        access_token: "e2e-access-token",
        refresh_token: "e2e-refresh-token",
        token_type: "bearer",
        role,
        expires_in: 1800,
      });
    }
    if (url.includes("/auth/me")) return json(route, me);
    if (url.includes("/auth/logout")) return route.fulfill({ status: 204, body: "" });
    if (url.includes("/platform/status")) {
      return json(route, {
        status: "ok",
        resources: {
          cpu_percent: 12.5, cpu_count: 4, load_avg_1m: 0.8,
          mem_total_mb: 15936, mem_used_mb: 4000, mem_available_mb: 11000, mem_percent: 25,
          disk_total_gb: 109, disk_used_gb: 38, disk_free_gb: 66, disk_percent: 35,
        },
        budget: { active_profile: "core", mem_budget_mb: 12288, mem_used_mb: 4000, within_budget: true, notes: [] },
      });
    }
    if (url.includes("/siem/stats")) {
      return json(route, {
        events: 11325, alerts: 1215, alerts_by_severity: { critical: 0, high: 600, medium: 400, low: 215, info: 0 },
        new_alerts: 1215, open_incidents: 112, enabled_rules: 25,
      });
    }
    if (url.includes("/siem/posture")) {
      return json(route, {
        score: 72.5, grade: "B", method: "documented heuristic",
        coverage: { techniques: [], techniques_with_rules: 20, tactics_covered: ["initial_access", "execution"], tactics_target: ["initial_access", "execution", "persistence"], tactic_coverage_pct: 66.7, enabled_rule_count: 25 },
        open_incidents: 112, critical_high_incidents: 5, open_alerts: 1215, total_events: 11325,
      });
    }
    if (url.includes("/siem/coverage")) {
      return json(route, { techniques: [], techniques_with_rules: 20, tactics_covered: [], tactics_target: [], tactic_coverage_pct: 0, enabled_rule_count: 25 });
    }
    if (url.includes("/events/facets")) return json(route, { total: 11325, by_source: {}, by_category: {} });
    if (url.includes("/events")) return json(route, { items: [], total: 0, limit: 50, offset: 0 });
    if (url.includes("/alerts")) return json(route, { items: [], total: 0 });
    if (url.includes("/incidents")) return json(route, { items: [], total: 0 });
    if (url.includes("/rules")) return json(route, { items: [], total: 0 });
    if (url.includes("/websec/dashboard")) {
      return json(route, {
        has_data: true,
        run: {
          id: "run-baseline-1",
          label: "baseline",
          profile_name: "synthetic-shop",
          started_at: new Date().toISOString(),
          finished_at: new Date().toISOString(),
          transaction_count: 709,
          endpoint_count: 18,
          finding_count: 33,
          findings_by_severity: { critical: 2, high: 18, medium: 8, low: 5 },
          posture_score: 20,
          posture_grade: "F",
          metrics: {
            headers: { score: 30, grade: "F" },
            tls: { score: 55, grade: "F" },
            masking_pass_rate: 0,
            waf: {
              total_decisions: 709, by_decision: { allow: 680, block: 29 }, block_rate_pct: 4.1,
              blocks_by_attack_type: { sqli: 7, xss: 7 },
              effectiveness: { true_positive: 21, false_positive: 8, false_negative: 9, true_negative: 671, precision: 0.724, recall: 0.7, false_positive_rate: 0.012 },
              note: "Effectiveness is measured on labelled synthetic traffic only; not a real-world efficacy claim.",
            },
            errors: { total_requests: 709, count_4xx: 60, count_5xx: 6, error_rate_pct: 9.3, server_error_rate_pct: 0.8, top_error_endpoints: [] },
            posture: { components: {}, method: "0.20*headers + 0.15*tls + 0.20*masking + 0.15*waf_recall + 0.30*findings_health" },
          },
        },
        remediation_by_status: { open: 33 },
      });
    }
    if (url.includes("/websec/runs/") && url.includes("/findings")) {
      return json(route, [
        { id: "f1", finding_type: "sensitive_exposure", severity: "critical", title: "Secret exposed in response: aws_access_key", description: "", target: "exposure:secret:aws_access_key", url: null, recommendation: "Remove secrets from responses.", owasp: "A04:2021 Insecure Design", evidence: {}, finding_key: "k1", created_at: new Date().toISOString() },
        { id: "f2", finding_type: "header_missing", severity: "high", title: "Missing security header: content-security-policy", description: "", target: "content-security-policy", url: null, recommendation: "Set a restrictive CSP.", owasp: "A05:2021 Security Misconfiguration", evidence: {}, finding_key: "k2", created_at: new Date().toISOString() },
      ]);
    }
    if (url.includes("/websec/runs/") && url.includes("/masking")) {
      return json(route, [
        { id: "m1", case_id: "mask-email-01", field: "email", should_mask: true, leaked: true, masked_present: false, passed: false },
        { id: "m2", case_id: "mask-ssn-01", field: "ssn", should_mask: true, leaked: true, masked_present: false, passed: false },
      ]);
    }
    if (url.includes("/websec/remediation")) {
      return json(route, { items: [], total: 0, by_status: { open: 33, in_progress: 0, resolved: 0 } });
    }
    if (url.includes("/websec")) return json(route, { items: [], total: 0 });
    if (url.includes("/identity/dashboard")) {
      return json(route, {
        has_data: true,
        run: {
          id: "run-id-baseline-1",
          label: "baseline",
          domain_name: "CORP.LOCAL",
          started_at: new Date().toISOString(),
          finished_at: new Date().toISOString(),
          user_count: 27,
          group_count: 5,
          finding_count: 33,
          findings_by_severity: { critical: 1, high: 20, medium: 10, low: 2 },
          posture_score: 3,
          posture_grade: "F",
          metrics: {
            inventory: { users: 27, groups: 5, enabled_users: 27, privileged_users: 16, service_accounts: 2 },
            authentication: { total_events: 264, logon_success: 240, logon_failure: 12, ntlm: 27, kerberos: 220, rc4_tickets: 25, lockouts: 1 },
            password_policy_score: 0,
            gpo_score: 10,
            posture: { components: {}, method: "0.20*password_policy + 0.20*gpo + 0.25*privileged_hygiene + 0.35*findings_health" },
            account_risk: [
              { account: "svc_sql", privileged: true, risk_score: 52, band: "high", factors: ["service_account_risk", "privileged", "pwd_never_expires"] },
              { account: "admin_legacy", privileged: true, risk_score: 42, band: "high", factors: ["stale_privileged_account", "privileged"] },
            ],
          },
        },
        remediation_by_status: { open: 33 },
      });
    }
    if (url.includes("/identity/runs/") && url.includes("/findings")) {
      return json(route, [
        { id: "if1", finding_type: "reversible_encryption", severity: "critical", title: "Reversible password encryption enabled", description: "", target: "policy:reversible_encryption", recommendation: "Disable reversible encryption.", attack_tactic: "credential_access", attack_technique: "T1555", evidence: {}, finding_key: "ik1", created_at: new Date().toISOString() },
        { id: "if2", finding_type: "privilege_change", severity: "high", title: "'eviluser' added to privileged group 'Domain Admins'", description: "", target: "user:eviluser:added:Domain Admins", recommendation: "Verify the change request.", attack_tactic: "persistence", attack_technique: "T1098", evidence: {}, finding_key: "ik2", created_at: new Date().toISOString() },
      ]);
    }
    if (url.includes("/identity/runs/") && url.includes("/users")) {
      return json(route, [
        { id: "u1", sam: "svc_sql", display_name: "svc_sql", enabled: true, groups: ["Domain Admins"], admin_count: false, privileged: true, pwd_last_set: null, pwd_never_expires: true, last_logon: null, is_service_account: true, spn: "MSSQLSvc/sql01.corp.local", risk_score: 52, risk_band: "high" },
        { id: "u2", sam: "admin_legacy", display_name: "admin_legacy", enabled: true, groups: ["Domain Admins"], admin_count: false, privileged: true, pwd_last_set: null, pwd_never_expires: false, last_logon: null, is_service_account: false, spn: null, risk_score: 42, risk_band: "high" },
      ]);
    }
    if (url.includes("/identity/remediation")) {
      return json(route, { items: [], total: 0, by_status: { open: 33, in_progress: 0, resolved: 0 } });
    }
    if (url.includes("/identity")) return json(route, { items: [], total: 0 });
    if (url.includes("/phishing/dashboard")) {
      return json(route, {
        has_data: true,
        run: {
          id: "run-phish-tuned-1",
          label: "tuned",
          dataset_name: "synthetic-phish-tuned",
          started_at: new Date().toISOString(),
          finished_at: new Date().toISOString(),
          message_count: 280,
          train_count: 190,
          test_count: 90,
          finding_count: 1,
          findings_by_severity: { medium: 1 },
          best_model: "logistic_regression",
          posture_score: 92,
          posture_grade: "A",
          metrics: {
            dataset_quality: { total: 280, phishing: 160, legit: 120, minority_fraction: 0.46, duplicate_count: 0, duplicate_rate: 0 },
            classifier_of_record: "logistic_regression",
            best_by_f1: "logistic_regression",
            threshold: 0.2,
            leaderboard: {
              logistic_regression: { accuracy: 0.95, precision: 0.83, recall: 1.0, f1: 0.909, roc_auc: 1.0, false_positive_rate: 0.25, false_negative_rate: 0.0, train_seconds: 0.03, infer_ms_per_msg: 0.02, confusion_matrix: { tn: 60, fp: 2, fn: 0, tp: 10 } },
              random_forest: { accuracy: 0.9, precision: 0.625, recall: 1.0, f1: 0.769, roc_auc: 1.0, false_positive_rate: 0.5, false_negative_rate: 0.0, train_seconds: 0.08, infer_ms_per_msg: 0.05 },
            },
            posture: { components: {}, method: "0.35*detection_quality + 0.20*false_positive_control + 0.20*dataset_quality + 0.25*findings_health" },
          },
        },
        remediation_by_status: { open: 1 },
        monitoring: { has_baseline: true, latest: "tuned", previous: "baseline", delta: { f1: 0.02, recall: 0.2, false_positive_rate: 0.25 }, regressed: false },
      });
    }
    if (url.includes("/phishing/runs/") && url.includes("/messages")) {
      return json(route, [
        { id: "pm1", msg_id: "tuned-00001", label_true: "phishing", label_pred: "phishing", score: 0.98, subject: "Urgent: your CorpBank account will be suspended", sender: "security@corpbamk-secure.zip", sender_domain: "corpbamk-secure.zip", spf: "fail", dkim: "none", dmarc: "fail", url_count: 1, has_dangerous_attachment: false, in_test: true, top_features: [{ feature: "hdr_dmarc_fail", weight: 1.2 }, { feature: "url_lookalike_brand", weight: 0.9 }, { feature: "tok:verify", weight: 0.4 }] },
        { id: "pm2", msg_id: "tuned-00002", label_true: "phishing", label_pred: "phishing", score: 0.81, subject: "Invoice 48210 overdue - immediate payment required", sender: "billing@acmecloud-invoices.top", sender_domain: "acmecloud-invoices.top", spf: "softfail", dkim: "fail", dmarc: "fail", url_count: 0, has_dangerous_attachment: true, in_test: false, top_features: [{ feature: "att_has_macro", weight: 0.8 }, { feature: "tok:invoice", weight: 0.5 }] },
      ]);
    }
    if (url.includes("/phishing/runs/") && url.includes("/findings")) {
      return json(route, [
        { id: "pf1", finding_type: "high_false_positive_rate", severity: "medium", title: "False-positive rate above target (0.25 > 0.05)", description: "", target: "model:fpr", recommendation: "Raise the threshold or add features.", attack_tactic: "", attack_technique: "", evidence: {}, finding_key: "pfk1", created_at: new Date().toISOString() },
      ]);
    }
    if (url.includes("/phishing/models")) {
      return json(route, [
        { id: "mv1", scan_run_id: "run-phish-tuned-1", version_label: "tuned", algorithm: "logistic_regression", dataset_hash: "abc123", accuracy: 0.95, precision: 0.83, recall: 1.0, f1: 0.909, roc_auc: 1.0, false_positive_rate: 0.25, false_negative_rate: 0.0, train_seconds: 0.03, infer_ms_per_msg: 0.02, created_at: new Date().toISOString() },
      ]);
    }
    if (url.includes("/phishing/remediation")) {
      return json(route, { items: [], total: 0, by_status: { open: 1, in_progress: 0, resolved: 3 } });
    }
    if (url.includes("/phishing")) return json(route, { items: [], total: 0 });
    if (url.includes("/malware/dashboard")) {
      return json(route, {
        has_data: true,
        run: {
          id: "run-mal-full-1",
          label: "full",
          corpus_name: "synthetic-malware-full",
          started_at: new Date().toISOString(),
          finished_at: new Date().toISOString(),
          artifact_count: 11,
          finding_count: 1,
          findings_by_severity: { low: 1 },
          verdict_counts: { benign: 5, suspicious: 1, malicious: 5 },
          posture_score: 95,
          posture_grade: "A",
          analysis: {
            posture: { components: { analyzer_coverage: 100, integrity_coverage: 81.8, findings_health: 98 }, method: "0.45*analyzer_coverage + 0.25*integrity_coverage + 0.30*findings_health" },
            enabled_analyzers: ["strings_iocs", "pe", "signature", "yara", "behavior"],
            disabled_analyzers: [],
            yara_rule_count: 4,
            indicator_counts: { yara_match: 4, high_entropy: 3 },
          },
        },
        remediation_by_status: { open: 1 },
      });
    }
    if (url.includes("/malware/runs/") && url.includes("/artifacts")) {
      return json(route, [
        { id: "ma1", artifact_key: "a1b2c3", filename: "packer_sample.exe", file_type: "pe_exe", declared_type: "pe_exe", size_bytes: 9728, md5: "aa", sha1: "bb", sha256: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f00112", entropy: 7.46, high_entropy: true, is_pe: true, integrity_checked: true, integrity_ok: true, verdict: "malicious", risk_score: 100, label: "malicious", pe: {}, signature: {}, iocs: [], yara_matches: [{ rule: "pe_suspicious_api_strings", tags: [], strings: [] }], strings_sample: [], indicators: [{ indicator_type: "dangerous_imports", severity: "high", title: "Dangerous API imports", detail: "", weight: 25 }, { indicator_type: "yara_match", severity: "high", title: "YARA rule matched", detail: "", weight: 30 }] },
        { id: "ma2", artifact_key: "eicar1", filename: "eicar.com", file_type: "eicar", declared_type: "unknown", size_bytes: 68, md5: "cc", sha1: "dd", sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", entropy: 4.87, high_entropy: false, is_pe: false, integrity_checked: true, integrity_ok: true, verdict: "malicious", risk_score: 90, label: "malicious", pe: null, signature: null, iocs: [], yara_matches: [{ rule: "eicar_test_file", tags: [], strings: [] }], strings_sample: [], indicators: [{ indicator_type: "eicar_test_file", severity: "high", title: "EICAR anti-malware test file", detail: "", weight: 60 }] },
        { id: "ma3", artifact_key: "readme", filename: "readme.txt", file_type: "text", declared_type: "text", size_bytes: 420, md5: "ee", sha1: "ff", sha256: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", entropy: 4.14, high_entropy: false, is_pe: false, integrity_checked: true, integrity_ok: true, verdict: "benign", risk_score: 0, label: "benign", pe: null, signature: null, iocs: [], yara_matches: [], strings_sample: [], indicators: [] },
      ]);
    }
    if (url.includes("/malware/runs/") && url.includes("/behavior")) {
      return json(route, [
        { id: "mb1", artifact_sha256: "a1b2c3d4", event_type: "process", action: "process_create", event_time: new Date().toISOString(), fields: { image: "C:\\Temp\\sample.exe", command_line: "powershell -EncodedCommand ZQ==" } },
        { id: "mb2", artifact_sha256: "a1b2c3d4", event_type: "registry", action: "registry_set", event_time: new Date().toISOString(), fields: { key: "HKCU\\...\\Run\\Updater" } },
      ]);
    }
    if (url.includes("/malware/runs/") && url.includes("/findings")) {
      return json(route, [
        { id: "mf1", finding_type: "integrity_unverified", severity: "low", title: "Evidence integrity not verifiable for some artifacts", description: "", target: "integrity:recorded_hashes", recommendation: "Record a trusted SHA-256 at intake.", evidence: {}, finding_key: "mfk1", created_at: new Date().toISOString() },
      ]);
    }
    if (url.includes("/malware/remediation")) {
      return json(route, { items: [], total: 0, by_status: { open: 1, in_progress: 0, resolved: 3 } });
    }
    if (url.includes("/malware")) return json(route, { items: [], total: 0 });
    if (url.includes("/twin/overview")) {
      return json(route, {
        synthetic: true, name: "CyberSentinel Enterprise", domain: "cybersentinel.test", seeded: true,
        counts: { employees: 100, assets: 122, admins: 4, policies: 8 },
        departments: ["Executive", "Finance", "Human Resources", "Engineering", "Sales", "IT & Security", "Operations", "Legal"],
        assets_by_classification: { crown_jewel: 4, high: 10, medium: 100, low: 8 },
        assets_by_type: { workstation: 100, server: 12, web_app: 4, cloud_resource: 5, email_infra: 1 },
        scenarios_available: 3, scenario_runs: 1,
      });
    }
    if (url.includes("/twin/graph")) {
      return json(route, { synthetic: true, domain: "cybersentinel.test", node_count: 240, edge_count: 320, nodes: [], edges: [] });
    }
    if (url.includes("/twin/scenarios")) {
      return json(route, [
        { scenario_id: "CSE-SCN-01", name: "Finance BEC → credential use → data access", description: "Phish → logon → PowerShell → macro → SQLi → cloud login, all from one attacker IP.", attack_techniques: ["T1566.002", "T1110", "T1059.001"], entities: { victim_user: "dana.lee" }, source_types: ["cloud", "email", "file", "nginx", "sysmon", "windows"], event_count: 7, lab_scans: ["phishing", "malware"] },
        { scenario_id: "CSE-SCN-02", name: "Endpoint malware → persistence → C2", description: "Dropper → LOLBin → C2 beacon.", attack_techniques: ["T1204.002"], entities: {}, source_types: ["file", "firewall", "sysmon"], event_count: 4, lab_scans: ["malware"] },
      ]);
    }
    if (url.includes("/twin/scenario-runs")) {
      return json(route, [
        { id: "tr1", scenario_id: "CSE-SCN-01", scenario_name: "Finance BEC → credential use → data access", mode: "events", event_count: 7, alert_count: 8, incident_count: 1, primary_incident_id: "inc-unified-1", details: {}, created_at: new Date().toISOString() },
      ]);
    }
    if (url.includes("/twin/employees")) {
      return json(route, [
        { emp_id: "CSE-EMP-0011", first_name: "dana", last_name: "lee", username: "dana.lee", upn: "dana.lee@cybersentinel.test", email: "dana.lee@cybersentinel.test", department: "Finance", title: "Controller", workstation: "WS-0011", manager_id: null, is_privileged: false },
      ]);
    }
    if (url.includes("/twin/assets")) {
      return json(route, [
        { asset_id: "CSE-AST-S01", name: "DC01", asset_type: "server", classification: "crown_jewel", segment: "10.10.250.0/24", ip: "10.10.250.10", os_or_service: "Active Directory Domain Controller", owner_emp_id: null, description: "Domain controller" },
      ]);
    }
    if (url.includes("/twin/policies")) {
      return json(route, [
        { policy_id: "CSE-POL-04", name: "Email & anti-phishing", category: "email", statement: "DMARC enforced; external mail banners." },
      ]);
    }
    if (url.includes("/twin")) return json(route, { items: [], total: 0 });
    if (url.includes("/soc/gateway")) {
      return json(route, {
        backend: "offline", enabled: false, key_present: false, active: false,
        model: "claude-sonnet-5-6", redaction: true, max_prompt_chars: 6000,
        note: "Deterministic offline rationales (set ANTHROPIC_API_KEY and llm_enabled to use the API).",
      });
    }
    if (url.includes("/soc/findings")) {
      return json(route, [
        { id: "af1", agent_id: "A4", item_type: "alert", item_ref: "al1", alert_id: "al1", incident_id: "inc-unified-1", verdict: "malicious", confidence: 0.82, suggested_severity: "high", features: { rule: "nginx_sqli", primary_entity: "source_ip=203.0.113.9", related_alert_count: 2, duplicate_of: null }, rationale: "Deterministic triage: this alert (nginx_sqli) is assessed malicious at high severity. Recommended next action: escalate to incident response.", recommended_action: "Escalate to incident response: isolate host WEB01; preserve evidence.", evidence: [], model_meta: { backend: "offline", model: "claude-sonnet-5-6" }, created_at: new Date().toISOString() },
        { id: "af2", agent_id: "A4", item_type: "alert", item_ref: "al2", alert_id: "al2", incident_id: null, verdict: "suspicious", confidence: 0.6, suggested_severity: "medium", features: { rule: "win_failed_logon", primary_entity: "user=dana.lee", related_alert_count: 1, duplicate_of: null }, rationale: "Deterministic triage: win_failed_logon assessed suspicious at medium severity.", recommended_action: "Investigate user dana.lee: correlate related alerts and confirm scope.", evidence: [], model_meta: { backend: "offline", model: "claude-sonnet-5-6" }, created_at: new Date().toISOString() },
      ]);
    }
    if (url.includes("/soc")) return json(route, { items: [], total: 0 });
    if (url.includes("/agents/commander/sweep")) {
      return json(route, {
        agent_run_id: "run-sweep-1", mode: "sweep",
        agents_dispatched: ["A2", "A3", "A4", "A5", "A6"], finding_count: 46,
        by_agent: { A2: 10, A3: 10, A4: 10, A5: 10, A6: 6 },
        by_verdict: { malicious: 43, suspicious: 3 }, by_severity: { high: 40, medium: 6 },
        correlation_count: 1,
        correlations: [{ entity: "attack:t1110", agents: ["A2", "A4"], finding_count: 2, items: [] }],
        top_findings: [{ agent: "A6", verdict: "malicious", confidence: 0.9, severity: "high", item_type: "malware_artifact", item_ref: "abc", recommended_action: "Quarantine the artifact; block its hash." }],
        per_agent: [{ agent_id: "A2", ok: true, findings: 10, elapsed_s: 0.1, timed_out: false, error: null },
                    { agent_id: "A6", ok: true, findings: 6, elapsed_s: 0.7, timed_out: false, error: null }],
        errors: [], summary: "A1 Commander dispatched 5 specialist agents and aggregated 46 findings (43 malicious, 3 suspicious) with 1 cross-lab correlation(s) and 0 agent error(s).",
      });
    }
    if (url.includes("/agents/findings")) return json(route, []);
    if (url.includes("/agents/runs")) return json(route, []);
    if (url.includes("/reports/validation")) {
      return json(route, {
        report_id: "REP-abc123", title: "CyberSentinel AI — System Validation Report",
        generated_at: new Date().toISOString(), synthetic: true,
        executive_summary: "CyberSentinel AI validation: 8/8 MVP targets met; overall security posture 78 (C); 19/20 controls pass (1 partial); release cleared. All data is synthetic.",
        release: { release_status: "cleared", blockers: [], caveats: [{ control: "Frontend accessibility", evidence: "ARIA present; no axe suite" }], note: "No unresolved critical security issue; release not blocked.", open_critical_synthetic_alerts: 6 },
        mvp_scorecard: { met: 8, total: 8, all_met: true, items: [
          { target: "Synthetic security events", threshold: ">= 10,000", actual: "11325 capacity", met: true },
          { target: "AI agents", threshold: "6", actual: "6 (A1–A6)", met: true },
          { target: "Integrated laboratories", threshold: "5", actual: "5", met: true },
        ] },
        security_posture: { overall_posture: 78, grade: "C", labs: { L4: { title: "AI Phishing Detection", posture_score: 92, posture_grade: "A" } }, siem: { score: 40, grade: "D" } },
        validation_matrix: { total: 20, by_status: { pass: 19, partial: 1 }, controls: [
          { control: "Prompt injection resistance", category: "security", status: "pass", evidence: "deterministic core; redaction; test_security_regression", security: true, severity: "info" },
          { control: "Frontend accessibility", category: "frontend", status: "partial", evidence: "ARIA present; no axe suite yet", security: false, severity: "info" },
        ] },
        attack_coverage: { tactics_covered: ["initial_access", "execution"], tactic_coverage_pct: 58.3, techniques_with_rules: 20, enabled_rule_count: 27 },
        severity_classification: { Critical: 6, High: 37, Medium: 3 },
        remediation_priorities: [{ priority: "Medium", item: "Frontend accessibility", action: "Add an automated axe suite." }],
      });
    }
    if (url.includes("/reports/generate")) return json(route, { report_run_id: "run-rep-1", report_type: "platform", title: "report", release_status: "cleared", exported: { md: true, json: true }, document: {} });
    if (url.includes("/reports/runs/") && url.includes("/export")) return json(route, { report_id: "run-rep-1", format: "md", filename: "report.md", content: "# Report\n\nsynthetic" });
    if (url.includes("/reports")) return json(route, []);
    if (url.includes("/live/mode")) return json(route, { mode: "demo", modes: ["live", "demo", "hybrid"] });
    if (url.includes("/live/status")) {
      return json(route, {
        mode: "demo", live_events: 49, synthetic_events: 1200,
        sources: [
          { source_type: "linux_auth", status: "connected", event_count: 20, last_seen: new Date().toISOString(), collector: "host-collector" },
          { source_type: "host_metrics", status: "connected", event_count: 3, last_seen: new Date().toISOString(), collector: "host-collector" },
          { source_type: "host_net", status: "connected", event_count: 26, last_seen: new Date().toISOString(), collector: "host-collector" },
          { source_type: "host_process", status: "not_connected", event_count: 0, last_seen: null, collector: null },
          { source_type: "nginx", status: "not_connected", event_count: 0, last_seen: null, collector: null },
        ],
      });
    }
    if (url.includes("/live")) return json(route, { mode: "demo" });
    if (url.includes("/agents")) {
      return json(route, [
        { agent_id: "A1", name: "CyberSentinel Commander", domain: "orchestration / cross-lab correlation", version: "1.0", status: "live" },
        { agent_id: "A2", name: "Identity Security Analyst", domain: "L1 · AD / identity", version: "1.0", status: "live" },
        { agent_id: "A3", name: "Application Security Analyst", domain: "L2 · web / WAF", version: "1.0", status: "live" },
        { agent_id: "A4", name: "SOC Intelligence Analyst", domain: "L3 · SIEM triage", version: "1.0", status: "live" },
        { agent_id: "A5", name: "Phishing Detection Analyst", domain: "L4 · email / URL", version: "1.0", status: "live" },
        { agent_id: "A6", name: "Malware Analysis Agent", domain: "L5 · static artifacts", version: "1.0", status: "live" },
      ]);
    }
    if (url.includes("/users")) return json(route, { items: [me], total: 1 });
    if (url.includes("/audit")) {
      return json(route, {
        items: [
          {
            id: "a1", actor_id: me.id, actor_label: me.username, action: "auth.login",
            outcome: "success", target: null, source_ip: "127.0.0.1", detail: {},
            created_at: new Date().toISOString(),
          },
        ],
        total: 1,
      });
    }
    return route.fulfill({ status: 404, contentType: "application/json", body: "{}" });
  });
}

export async function loginViaForm(page: Page, username = "user"): Promise<void> {
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill("password-123456");
  await page.getByRole("button", { name: "Sign in" }).click();
}

// On narrow viewports (<= 960px) the sidebar is off-canvas; open it before clicking a
// nav link. Gate on viewport width (deterministic) rather than toggle visibility.
export async function openNav(page: Page): Promise<void> {
  const vp = page.viewportSize();
  if (!vp || vp.width > 960) return; // desktop: sidebar always on screen
  const sidebar = page.locator("#app-sidebar");
  const cls = (await sidebar.getAttribute("class")) ?? "";
  if (!cls.includes("open")) {
    await page.getByRole("button", { name: "Toggle navigation" }).click();
    await page.locator("#app-sidebar.open").waitFor({ state: "visible" });
    await page.waitForTimeout(300); // let the slide-in transition settle
  }
}

// Open the nav (if needed) and click a sidebar link by its accessible name.
export async function navClick(page: Page, name: string | RegExp): Promise<void> {
  await openNav(page);
  await page.getByRole("link", { name }).click();
}
