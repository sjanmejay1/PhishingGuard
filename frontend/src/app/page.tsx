import { connection } from "next/server";

import AnalyzerApp from "@/components/AnalyzerApp";
import { MAX_EMAIL_BYTES } from "@/lib/server/backend";

export default async function Page() {
  // Render per request so every response gets a fresh CSP nonce (see src/proxy.ts).
  await connection();
  return <AnalyzerApp maxBytes={MAX_EMAIL_BYTES} />;
}
