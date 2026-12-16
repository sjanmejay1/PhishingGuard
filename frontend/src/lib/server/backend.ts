import "server-only";

/**
 * Server-side access to the Python analysis API.
 * The API key never leaves the server: the browser only talks to our own /api routes.
 */

const DEFAULT_BACKEND_URL = "http://127.0.0.1:8000";

function parseBackendUrl(): string {
  const raw = (process.env.BACKEND_URL || DEFAULT_BACKEND_URL).trim().replace(/\/+$/, "");
  const url = new URL(raw);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("BACKEND_URL must be an http(s) URL");
  }
  return url.toString().replace(/\/+$/, "");
}

export const MAX_EMAIL_BYTES = Number.parseInt(process.env.MAX_EMAIL_BYTES ?? "", 10) || 10 * 1024 * 1024;
/** Transport cap: JSON escaping of pasted sources can roughly double their size. */
export const MAX_REQUEST_BYTES = MAX_EMAIL_BYTES * 2 + 64 * 1024;

export function backendUrl(path: string): string {
  return `${parseBackendUrl()}${path}`;
}

export function backendHeaders(init?: Record<string, string>): Headers {
  const headers = new Headers(init);
  const key = process.env.BACKEND_API_KEY?.trim();
  if (key) headers.set("X-API-Key", key);
  headers.set("Accept", "application/json");
  return headers;
}

const IP_PATTERN = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{2,45})$/i;

/**
 * Client IP to pass to the backend's rate limiter. X-Forwarded-For is client-controlled unless a
 * trusted reverse proxy overwrites it, so it is only used when TRUST_PROXY_HEADERS=true.
 */
export function clientIp(request: Request): string | null {
  if (process.env.TRUST_PROXY_HEADERS !== "true") return null;
  const forwarded = request.headers.get("x-forwarded-for") ?? "";
  const last = forwarded.split(",").map((part) => part.trim()).filter(Boolean).pop();
  return last && IP_PATTERN.test(last) ? last : null;
}

/**
 * CSRF defence for state-changing routes: browsers send Sec-Fetch-Site / Origin on every POST,
 * so anything cross-site is rejected. Non-browser clients (no Origin) are allowed; the backend
 * still applies its own authentication and rate limits.
 */
export function isSameOrigin(request: Request): boolean {
  const site = request.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") return false;
  const origin = request.headers.get("origin");
  if (!origin) return true;
  let originHost: string;
  try {
    originHost = new URL(origin).host;
  } catch {
    return false;
  }
  const hosts = [request.headers.get("host"), request.headers.get("x-forwarded-host")]
    .filter((h): h is string => Boolean(h))
    .map((h) => h.split(",")[0].trim().toLowerCase());
  return hosts.includes(originHost.toLowerCase());
}

/** Read a request body without ever buffering more than `limit` bytes. */
export async function readBodyWithLimit(request: Request, limit: number): Promise<Uint8Array | null> {
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

export function jsonError(status: number, detail: string, extraHeaders?: Record<string, string>): Response {
  return Response.json({ detail }, { status, headers: { "Cache-Control": "no-store", ...extraHeaders } });
}

/** Forward a backend response, accepting JSON only (never reflect arbitrary upstream content). */
export async function relayJson(upstream: Response): Promise<Response> {
  const contentType = upstream.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    return jsonError(502, "The analysis service returned an unexpected response.");
  }
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  };
  const retryAfter = upstream.headers.get("retry-after");
  if (retryAfter && /^\d{1,5}$/.test(retryAfter)) headers["Retry-After"] = retryAfter;
  return new Response(await upstream.text(), { status: upstream.status, headers });
}

export function upstreamFailure(error: unknown): Response {
  if (error instanceof DOMException && (error.name === "TimeoutError" || error.name === "AbortError")) {
    return jsonError(504, "The analysis took too long and was stopped. Try a smaller email.");
  }
  return jsonError(502, "The analysis service is not reachable. Start the backend and try again.");
}
