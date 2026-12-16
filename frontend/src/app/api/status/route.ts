import { backendHeaders, backendUrl, relayJson, upstreamFailure } from "@/lib/server/backend";

/** Which threat-intel sources are active (no secrets: the backend only reports enabled/disabled). */
export async function GET(): Promise<Response> {
  try {
    const upstream = await fetch(backendUrl("/api/v1/providers"), {
      headers: backendHeaders(),
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    return await relayJson(upstream);
  } catch (error) {
    return upstreamFailure(error);
  }
}
