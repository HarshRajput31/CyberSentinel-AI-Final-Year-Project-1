export interface LabConfig {
  id: string;
  slug: string;
  title: string;
  agent: string;
  summary: string;
  phase: string;
  willDo: string[];
}

// Mirrors docs/LAB_SPECIFICATIONS.md. All labs are "planned" in Phase 02.
export const LABS: Record<string, LabConfig> = {
  l1: {
    id: "L1",
    slug: "l1",
    title: "Active Directory Security & Defense Lab",
    agent: "A2 · Identity Security Analyst",
    summary:
      "Generates synthetic AD / authentication telemetry (logons, Kerberos, group changes) for identity-threat detection.",
    phase: "Phase 05 (live)",
    willDo: [
      "Synthetic identity and authentication log generation",
      "Detections for brute force, off-hours and privilege changes",
      "Telemetry feed into the centralized SIEM",
    ],
  },
  l2: {
    id: "L2",
    slug: "l2",
    title: "Web Application Security & WAF Defense Lab",
    agent: "A3 · Application Security Analyst",
    summary:
      "Generates synthetic web / WAF telemetry with injected OWASP-style attack patterns for detection and WAF tuning.",
    phase: "Phase 04 (live)",
    willDo: [
      "Synthetic web and WAF log generation",
      "SQLi / XSS / traversal signatures and anomaly detection",
      "WAF-bypass detection telemetry",
    ],
  },
  l3: {
    id: "L3",
    slug: "l3",
    title: "SIEM & SOC Log Monitoring Lab",
    agent: "A4 · SOC Intelligence Analyst",
    summary:
      "The integration backbone: ingest → index → detect → triage across all lab telemetry.",
    phase: "Phase 03–04 (MVP spine)",
    willDo: [
      "Multi-source synthetic log ingestion",
      "Detection rules raising alerts",
      "AI-assisted triage of alerts",
    ],
  },
  l4: {
    id: "L4",
    slug: "l4",
    title: "AI-Powered Phishing Simulation & Detection Lab",
    agent: "A5 · Phishing Detection Analyst",
    summary:
      "Generates labelled synthetic phishing + benign corpora and classifies them. No real email is ever sent.",
    phase: "Phase 06 (live)",
    willDo: [
      "Synthetic, labelled phishing / benign dataset generation",
      "CPU ML classifier (TF-IDF + LogReg/RF) with explainable indicators",
      "Measured detection metrics on a held-out, leakage-controlled split",
    ],
  },
  l5: {
    id: "L5",
    slug: "l5",
    title: "Isolated Malware Analysis Sandbox",
    agent: "A6 · Malware Analysis Agent",
    summary:
      "Static analysis of artifacts in an isolated, gateway-less workspace. No execution in the MVP.",
    phase: "Phase 07 (live, static) · P2 (dynamic)",
    willDo: [
      "Artifact intake into an isolated workspace",
      "Hashes, strings, entropy, PE metadata and YARA matching",
      "Risk summary with no sample execution",
    ],
  },
};
