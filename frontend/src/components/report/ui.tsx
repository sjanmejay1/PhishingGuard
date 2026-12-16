"use client";

import { useState, useSyncExternalStore, type ReactNode } from "react";

import { safeReference } from "@/lib/format";
import type { IntelHit } from "@/lib/types";

export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="fact">
      <dt className="fact__label">{label}</dt>
      <dd className="fact__value">{children}</dd>
    </div>
  );
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      setState("failed");
    }
    window.setTimeout(() => setState("idle"), 1600);
  }
  return (
    <button type="button" className="copy" onClick={copy} title={value.length > 200 ? undefined : value}>
      <span aria-live="polite">{state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}</span>
    </button>
  );
}

export function Tags({ items }: { items: string[] }) {
  if (!items.length) return null;
  return (
    <ul className="tags">
      {items.map((item) => (
        <li key={item} className="tag">
          {item}
        </li>
      ))}
    </ul>
  );
}

const INTEL_WORD: Record<IntelHit["verdict"], string> = {
  malicious: "Malicious",
  suspicious: "Suspicious",
  clean: "No detections",
  unknown: "Not found",
  error: "Lookup error",
};

export function IntelHits({ hits }: { hits: IntelHit[] }) {
  if (!hits.length) return null;
  return (
    <ul className="intel">
      {hits.map((hit, index) => {
        const reference = safeReference(hit);
        return (
          <li key={`${hit.provider}-${index}`} className={`intel__hit intel__hit--${hit.verdict}`}>
            <span className="intel__provider">{hit.provider}</span>
            <span className="intel__verdict">{INTEL_WORD[hit.verdict]}</span>
            {hit.detail && <span className="intel__detail">{hit.detail}</span>}
            {reference && (
              <a className="intel__link" href={reference} target="_blank" rel="noopener noreferrer">
                Open {hit.provider} report
              </a>
            )}
          </li>
        );
      })}
    </ul>
  );
}

const subscribeMotion = (callback: () => void) => {
  const query = window.matchMedia("(prefers-reduced-motion: reduce)");
  query.addEventListener("change", callback);
  return () => query.removeEventListener("change", callback);
};

export function usePrefersReducedMotion(): boolean {
  return useSyncExternalStore(
    subscribeMotion,
    () => window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    () => true,
  );
}

export function ShowMore<T>({
  items,
  initial,
  render,
  noun,
}: {
  items: T[];
  initial: number;
  render: (item: T, index: number) => ReactNode;
  noun: string;
}) {
  const [expanded, setExpanded] = useState(false);
  const visible = expanded ? items : items.slice(0, initial);
  return (
    <>
      {visible.map(render)}
      {items.length > initial && (
        <li className="show-more">
          <button type="button" className="button button--quiet button--small" onClick={() => setExpanded(!expanded)}>
            {expanded ? `Show fewer ${noun}` : `Show all ${items.length} ${noun}`}
          </button>
        </li>
      )}
    </>
  );
}
