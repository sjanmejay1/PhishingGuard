"use client";

import { VERDICT_ZONES } from "@/lib/format";
import type { AnalysisReport, VerdictLevel } from "@/lib/types";

import { usePrefersReducedMotion } from "./ui";

function RiskRuler({ score, level }: { score: number; level: VerdictLevel }) {
  const reduceMotion = usePrefersReducedMotion();
  // keep the 8-unit needle fully visible at both ends of the scale
  const x = Math.min(996, Math.max(4, (Math.max(0, Math.min(100, score)) / 100) * 1000));
  return (
    <div className="ruler">
      <svg className="ruler__bar" viewBox="0 0 1000 36" preserveAspectRatio="none" aria-hidden="true" focusable="false">
        {VERDICT_ZONES.map((zone) => (
          <rect
            key={zone.level}
            className={`ruler__zone ruler__zone--${zone.level}${zone.level === level ? " ruler__zone--current" : ""}`}
            x={zone.from * 10}
            y={6}
            width={(zone.to - zone.from) * 10}
            height={24}
          />
        ))}
        <g transform={reduceMotion ? `translate(${x} 0)` : undefined}>
          {!reduceMotion && (
            <animateTransform
              attributeName="transform"
              type="translate"
              from="0 0"
              to={`${x} 0`}
              dur="0.9s"
              fill="freeze"
              calcMode="spline"
              keyTimes="0;1"
              keySplines="0.16 1 0.3 1"
            />
          )}
          <rect className="ruler__needle" x={-4} y={0} width={8} height={36} />
        </g>
      </svg>
      <ol className="ruler__scale">
        {VERDICT_ZONES.map((zone) => (
          <li
            key={zone.level}
            className={`ruler__label ruler__label--${zone.level}${zone.level === level ? " ruler__label--current" : ""}`}
          >
            <span className="ruler__name">{zone.label}</span>
            <span className="ruler__range">
              {zone.from}–{zone.to === 100 ? 100 : zone.to - 1}
            </span>
          </li>
        ))}
      </ol>
    </div>
  );
}

interface Props {
  report: AnalysisReport;
  headingLevel: 1 | 3;
  onReset?: () => void;
}

export default function VerdictBand({ report, headingLevel, onReset }: Props) {
  const { verdict, message } = report;
  const Heading = headingLevel === 1 ? "h1" : "h3";

  function download() {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `phishing-analysis-${report.id.slice(0, 8)}.json`;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  return (
    <header className={`verdict verdict--${verdict.level}${headingLevel === 3 ? " verdict--nested" : ""}`}>
      <div className="verdict__inner">
        <div className="verdict__headline">
          <Heading className="verdict__label">{verdict.label}</Heading>
          <p className="verdict__score">
            Risk score <strong>{verdict.score}</strong> of 100
          </p>
        </div>
        <p className="verdict__summary">{verdict.summary}</p>
        <RiskRuler score={verdict.score} level={verdict.level} />

        <div className="verdict__details">
          <dl className="verdict__message">
            <div>
              <dt>Subject</dt>
              <dd>{message.subject || "(no subject)"}</dd>
            </div>
            <div>
              <dt>From</dt>
              <dd>
                {message.from_address.display_name && <span>{message.from_address.display_name} </span>}
                <code>{message.from_address.address || "(no address)"}</code>
              </dd>
            </div>
          </dl>
          {verdict.top_reasons.length > 0 && (
            <div className="verdict__reasons">
              <p className="verdict__reasons-title">Why</p>
              <ul>
                {verdict.top_reasons.map((reason) => (
                  <li key={reason}>{reason}</li>
                ))}
              </ul>
            </div>
          )}
        </div>

        {onReset && (
          <div className="verdict__actions">
            <button type="button" className="button button--primary" onClick={onReset}>
              Analyze another email
            </button>
            <button type="button" className="button button--secondary" onClick={download}>
              Download report (JSON)
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
