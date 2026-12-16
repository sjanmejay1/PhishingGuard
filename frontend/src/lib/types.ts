// Mirrors backend/phishanalyzer/models.py — the API contract.

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Category = "header" | "authentication" | "url" | "attachment" | "content" | "threat_intel";
export type VerdictLevel = "safe" | "suspicious" | "likely_phishing" | "malicious";
export type IntelVerdict = "malicious" | "suspicious" | "clean" | "unknown" | "error";

export interface Finding {
  rule_id: string;
  category: Category;
  severity: Severity;
  score: number;
  title: string;
  description: string;
  evidence: string[];
}

export interface Address {
  display_name: string;
  address: string;
  domain: string;
}

export interface Hop {
  index: number;
  from_host: string | null;
  from_ip: string | null;
  by_host: string | null;
  protocol: string | null;
  timestamp: string | null;
  delay_seconds: number | null;
  raw: string;
}

export interface HeaderField {
  name: string;
  value: string;
}

export interface HeaderReport {
  hops: Hop[];
  originating_ip: string | null;
  x_originating_ip: string | null;
  total_delay_seconds: number | null;
  raw: HeaderField[];
}

export interface IntelHit {
  provider: string;
  indicator: string;
  indicator_type: "url" | "domain" | "ip" | "hash";
  verdict: IntelVerdict;
  detail: string;
  reference: string | null;
}

export interface SpfResult {
  result: string;
  domain: string | null;
  ip: string | null;
  helo: string | null;
  explanation: string;
}

export interface DkimSignatureResult {
  domain: string | null;
  selector: string | null;
  algorithm: string | null;
  result: string;
  reason: string;
  aligned: boolean;
}

export interface DmarcResult {
  result: string;
  from_domain: string | null;
  record_domain: string | null;
  policy: string | null;
  subdomain_policy: string | null;
  pct: number | null;
  adkim: string;
  aspf: string;
  record: string | null;
  spf_aligned: boolean;
  dkim_aligned: boolean;
}

export interface ReportedAuth {
  authserv_id: string | null;
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
  dmarc_policy: string | null;
  arc: string | null;
  compauth: string | null;
  smtp_mailfrom: string | null;
  header_from: string | null;
  raw: string | null;
}

export interface AuthenticationReport {
  spf: SpfResult;
  dkim: DkimSignatureResult[];
  dmarc: DmarcResult;
  reported: ReportedAuth | null;
  connecting_ip: string | null;
  ip_source: string | null;
  checked_live: boolean;
  from_domain_resolves: boolean | null;
  effective_spf: string;
  effective_dkim: string;
  effective_dmarc: string;
}

export interface UrlInfo {
  url: string;
  defanged: string;
  scheme: string;
  host: string;
  registrable_domain: string;
  sources: string[];
  anchor_texts: string[];
  unwrapped_from: string | null;
  flags: string[];
  intel: IntelHit[];
  risk: number;
}

export interface ArchiveEntry {
  name: string;
  size: number;
  compressed_size: number;
  encrypted: boolean;
  flags: string[];
}

export interface AttachmentInfo {
  filename: string;
  content_type: string;
  detected_type: string;
  extension: string;
  size: number;
  md5: string;
  sha1: string;
  sha256: string;
  entropy: number;
  is_inline: boolean;
  flags: string[];
  archive_entries: ArchiveEntry[];
  intel: IntelHit[];
  risk: number;
}

export interface BodyInfo {
  text_preview: string;
  text_length: number;
  html_length: number;
  has_text: boolean;
  has_html: boolean;
  link_count: number;
  image_count: number;
  form_count: number;
  script_count: number;
  hidden_text_chars: number;
}

export interface MessageSummary {
  subject: string;
  from_address: Address;
  sender: Address | null;
  reply_to: Address[];
  return_path: string | null;
  to: Address[];
  cc: Address[];
  date: string | null;
  message_id: string | null;
  x_mailer: string | null;
  size_bytes: number;
}

export interface ProviderStatus {
  name: string;
  kind: "feed" | "dnsbl" | "api";
  enabled: boolean;
  status: "ok" | "disabled" | "error" | "stale" | "not_loaded";
  detail: string;
}

export interface Verdict {
  level: VerdictLevel;
  label: string;
  score: number;
  summary: string;
  top_reasons: string[];
}

export interface AnalysisReport {
  id: string;
  analyzed_at: string;
  duration_ms: number;
  input_sha256: string;
  verdict: Verdict;
  message: MessageSummary;
  headers: HeaderReport;
  authentication: AuthenticationReport;
  urls: UrlInfo[];
  attachments: AttachmentInfo[];
  body: BodyInfo;
  findings: Finding[];
  intel_providers: ProviderStatus[];
  embedded_reports: AnalysisReport[];
  warnings: string[];
}

export interface ProvidersResponse {
  providers: ProviderStatus[];
  dns_checks: boolean;
  online_lookups: boolean;
  max_email_bytes: number;
}

export interface ApiError {
  detail: string;
}
