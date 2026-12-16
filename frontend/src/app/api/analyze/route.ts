import {
  MAX_REQUEST_BYTES,
  backendHeaders,
  backendUrl,
  clientIp,
  isSameOrigin,
  jsonError,
  readBodyWithLimit,
  relayJson,
  upstreamFailure,
} from "@/lib/server/backend";

export const maxDuration = 120;

/**
 * Same-origin proxy to the analysis API.
 * - multipart/form-data (field "file")  -> POST /api/v1/analyze
 * - application/json {"raw": "..."}     -> POST /api/v1/analyze/raw
 */
export async function POST(request: Request): Promise<Response> {
  if (!isSameOrigin(request)) {
    return jsonError(403, "Cross-site requests are not allowed.");
  }

  const contentType = request.headers.get("content-type") ?? "";
  let target: string;
  if (contentType.toLowerCase().startsWith("multipart/form-data")) {
    target = "/api/v1/analyze";
  } else if (contentType.toLowerCase().startsWith("application/json")) {
    target = "/api/v1/analyze/raw";
  } else {
    return jsonError(415, "Upload an .eml file or paste the message source.");
  }

  const declared = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > MAX_REQUEST_BYTES) {
    return jsonError(413, "The email is larger than the allowed size.");
  }
  const body = await readBodyWithLimit(request, MAX_REQUEST_BYTES);
  if (body === null) {
    return jsonError(413, "The email is larger than the allowed size.");
  }

  const headers = backendHeaders({ "Content-Type": contentType });
  const ip = clientIp(request);
  if (ip) headers.set("X-Forwarded-For", ip);

  try {
    const upstream = await fetch(backendUrl(target), {
      method: "POST",
      headers,
      body: body as BodyInit,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(110_000),
    });
    return await relayJson(upstream);
  } catch (error) {
    return upstreamFailure(error);
  }
}
