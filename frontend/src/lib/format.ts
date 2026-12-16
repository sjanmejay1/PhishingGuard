import type { Finding, IntelHit, Severity, VerdictLevel } from "./types";

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const VERDICT_ZONES: { level: VerdictLevel; label: string; from: number; to: number }[] = [
  { level: "safe", label: "Likely safe", from: 0, to: 20 },
  { level: "suspicious", label: "Suspicious", from: 20, to: 45 },
  { level: "likely_phishing", label: "Likely phishing", from: 45, to: 70 },
  { level: "malicious", label: "Malicious", from: 70, to: 100 },
];

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const trim = (value: number) => value.toFixed(1).replace(/\.0$/, "");
  if (bytes < 1024 * 1024) return `${trim(bytes / 1024)} KB`;
  return `${trim(bytes / (1024 * 1024))} MB`;
}

export function formatSeconds(seconds: number | null): string {
  if (seconds === null || Number.isNaN(seconds)) return "";
  const abs = Math.abs(seconds);
  const sign = seconds < 0 ? "−" : "+";
  if (abs < 60) return `${sign}${abs.toFixed(abs < 10 ? 1 : 0)} s`;
  if (abs < 3600) return `${sign}${Math.round(abs / 60)} min`;
  if (abs < 86400) return `${sign}${(abs / 3600).toFixed(1)} h`;
  return `${sign}${(abs / 86400).toFixed(1)} days`;
}

export function formatDate(iso: string | null): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function scoreText(score: number): string {
  if (score > 0) return `+${score}`;
  if (score < 0) return `−${Math.abs(score)}`;
  return "";
}

/** Result words from SPF/DKIM/DMARC mapped to a visual tone. */
export function authTone(result: string): "pass" | "fail" | "warn" | "neutral" {
  const value = result.toLowerCase();
  if (value === "pass" || value === "bestguesspass") return "pass";
  if (["fail", "hardfail", "permerror"].includes(value)) return "fail";
  if (["softfail", "none", "temperror", "neutral", "policy"].includes(value)) return "warn";
  return "neutral";
}

export function authWord(result: string): string {
  const map: Record<string, string> = {
    pass: "Pass",
    fail: "Fail",
    hardfail: "Fail",
    softfail: "Soft fail",
    none: "None",
    neutral: "Neutral",
    permerror: "Error",
    temperror: "Temporary error",
    not_checked: "Not checked",
    unknown: "Unknown",
    bestguesspass: "Best-guess pass",
  };
  return map[result.toLowerCase()] ?? result;
}

export type SectionKey = "sender" | "authentication" | "route" | "links" | "attachments" | "message" | "other";

const ROUTE_RULES = new Set(["HDR_RECEIVED_TIME_ANOMALY", "HDR_NO_RECEIVED", "INTEL_IP_LISTED", "INTEL_IP_SUSPICIOUS"]);

export function sectionFor(finding: Finding): SectionKey {
  const id = finding.rule_id;
  if (ROUTE_RULES.has(id)) return "route";
  if (id.startsWith("AUTH_")) return "authentication";
  if (id.startsWith("HDR_") || id === "INTEL_SENDER_DOMAIN_LISTED") return "sender";
  if (id.startsWith("URL_") || ["INTEL_URL_MALICIOUS", "INTEL_DOMAIN_MALICIOUS", "INTEL_SUSPICIOUS"].includes(id)) {
    return "links";
  }
  if (id.startsWith("ATT_") || id === "INTEL_HASH_MALICIOUS" || id === "EMBEDDED_MESSAGE_RISK") return "attachments";
  if (id.startsWith("CNT_")) return "message";
  return "other";
}

export function groupFindings(findings: Finding[]): Record<SectionKey, Finding[]> {
  const groups: Record<SectionKey, Finding[]> = {
    sender: [], authentication: [], route: [], links: [], attachments: [], message: [], other: [],
  };
  for (const finding of findings) groups[sectionFor(finding)].push(finding);
  return groups;
}

const REFERENCE_HOSTS = new Set(["www.virustotal.com", "www.abuseipdb.com", "urlhaus.abuse.ch", "bazaar.abuse.ch"]);

/** Only well-known threat-intel sites may be rendered as clickable references. */
export function safeReference(hit: IntelHit): string | null {
  if (!hit.reference) return null;
  try {
    const url = new URL(hit.reference);
    return url.protocol === "https:" && REFERENCE_HOSTS.has(url.hostname) ? url.toString() : null;
  } catch {
    return null;
  }
}

export function intelSummary(hits: IntelHit[]): IntelHit[] {
  return hits.filter((hit) => hit.verdict !== "unknown" && hit.verdict !== "error");
}
