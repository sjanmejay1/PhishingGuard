"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import type { AnalysisReport, ProvidersResponse } from "@/lib/types";

import Intake, { type Submission } from "./Intake";
import ProviderList from "./ProviderList";
import Report from "./report/Report";

type State =
  | { phase: "intake"; error?: string }
  | { phase: "analyzing" }
  | { phase: "report"; report: AnalysisReport };

async function readError(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { detail?: unknown };
    if (typeof body.detail === "string" && body.detail.length < 500) return body.detail;
  } catch {
    // fall through to the generic message
  }
  if (response.status === 429) return "Too many analyses in a short time. Wait a minute and try again.";
  if (response.status === 413) return "The email is larger than the allowed size.";
  return `The analysis failed (HTTP ${response.status}). Try again.`;
}

export default function AnalyzerApp({ maxBytes }: { maxBytes: number }) {
  const [state, setState] = useState<State>({ phase: "intake" });
  const [providers, setProviders] = useState<ProvidersResponse | null>(null);
  const [providersError, setProvidersError] = useState(false);
  const mainRef = useRef<HTMLElement>(null);

  useEffect(() => {
    // The backend may still be starting when the page loads, so retry a few times before giving up.
    const controller = new AbortController();
    let timer: number | undefined;
    let attempts = 0;
    const load = () => {
      attempts += 1;
      fetch("/api/status", { signal: controller.signal, cache: "no-store" })
        .then(async (response) => {
          if (!response.ok) throw new Error(String(response.status));
          setProviders((await response.json()) as ProvidersResponse);
          setProvidersError(false);
        })
        .catch((error: unknown) => {
          if (error instanceof DOMException && error.name === "AbortError") return;
          setProvidersError(true);
          if (attempts < 10) timer = window.setTimeout(load, 3000);
        });
    };
    load();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, []);

  const analyze = useCallback(async (submission: Submission) => {
    setState({ phase: "analyzing" });
    try {
      let response: Response;
      if (submission.kind === "file") {
        const form = new FormData();
        form.append("file", submission.file, submission.file.name);
        response = await fetch("/api/analyze", { method: "POST", body: form, cache: "no-store" });
      } else {
        response = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ raw: submission.text }),
          cache: "no-store",
        });
      }
      if (!response.ok) {
        setState({ phase: "intake", error: await readError(response) });
        return;
      }
      const report = (await response.json()) as AnalysisReport;
      setState({ phase: "report", report });
      requestAnimationFrame(() => {
        window.scrollTo({ top: 0 });
        mainRef.current?.focus();
      });
    } catch {
      setState({ phase: "intake", error: "Could not reach the analyzer. Check that the app is still running." });
    }
  }, []);

  const reset = useCallback(() => {
    setState({ phase: "intake" });
    requestAnimationFrame(() => mainRef.current?.focus());
  }, []);

  const activeSources = providers?.providers.filter((p) => p.enabled).length ?? 0;

  return (
    <>
      <header className="topbar">
        <div className="topbar__inner">
          <span className="wordmark">
            <svg aria-hidden="true" viewBox="0 0 32 32" className="wordmark__icon">
              <rect x="3" y="7" width="26" height="18" rx="2.5" fill="none" stroke="currentColor" strokeWidth="2.2" />
              <path d="M4.5 9 16 17.5 27.5 9" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinejoin="round" />
            </svg>
            Phishing Email Analyzer
          </span>
          {providers && (
            <span className="topbar__status">
              {activeSources} of {providers.providers.length} threat-intel sources active
            </span>
          )}
        </div>
      </header>

      <main ref={mainRef} tabIndex={-1} className="main" aria-busy={state.phase === "analyzing"}>
        {state.phase === "report" ? (
          <Report report={state.report} onReset={reset} />
        ) : (
          <div className="intake-layout">
            <Intake
              maxBytes={providers?.max_email_bytes ?? maxBytes}
              busy={state.phase === "analyzing"}
              error={state.phase === "intake" ? state.error : undefined}
              onSubmit={analyze}
            />
            <aside className="intake-notes" aria-label="About this tool">
              <section className="note-block">
                <h2 className="note-block__title">Handled safely</h2>
                <ul className="plain-list">
                  <li>Nothing in the email is opened, rendered or clicked.</li>
                  <li>Links are shown defanged, as plain text.</li>
                  <li>The email is analyzed in memory and not stored.</li>
                  <li>Threat-intel services receive only links, domains, IPs and file hashes, never the email itself.</li>
                </ul>
              </section>
              <section className="note-block">
                <h2 className="note-block__title">Getting the message source</h2>
                <dl className="howto">
                  <dt>Gmail</dt>
                  <dd>Open the email, choose More, then Show original, then Download original.</dd>
                  <dt>Outlook</dt>
                  <dd>Open the email, choose More actions, View, then View message source. Copy everything.</dd>
                  <dt>Apple Mail</dt>
                  <dd>View, Message, Raw Source. Or drag the email to your desktop to get an .eml file.</dd>
                  <dt>Thunderbird</dt>
                  <dd>Press Ctrl+U (View Source), or File, Save As to get an .eml file.</dd>
                </dl>
              </section>
              <section className="note-block">
                <h2 className="note-block__title">Threat intelligence</h2>
                {providers ? (
                  <ProviderList providers={providers} />
                ) : providersError ? (
                  <p className="muted">The analysis service is not reachable yet. Start the backend to see which sources are active.</p>
                ) : (
                  <p className="muted">Checking sources…</p>
                )}
              </section>
            </aside>
          </div>
        )}
      </main>
    </>
  );
}
