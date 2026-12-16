"use client";

import { useState } from "react";

import { SEVERITY_LABEL, scoreText } from "@/lib/format";
import type { Finding } from "@/lib/types";

const EVIDENCE_PREVIEW = 4;

function FindingNote({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false);
  const evidence = open ? finding.evidence : finding.evidence.slice(0, EVIDENCE_PREVIEW);
  const score = scoreText(finding.score);
  const trust = finding.score < 0;
  return (
    <li className={`note note--${trust ? "trust" : finding.severity}`}>
      <div className="note__head">
        <span className="note__severity">{trust ? "Reassuring" : SEVERITY_LABEL[finding.severity]}</span>
        {score && (
          <span className="note__score" title={trust ? "Lowers the risk score" : "Added to the risk score"}>
            {score}
          </span>
        )}
      </div>
      <p className="note__title">{finding.title}</p>
      <p className="note__text">{finding.description}</p>
      {evidence.length > 0 && (
        <ul className="note__evidence">
          {evidence.map((item, index) => (
            <li key={index}>
              <code>{item}</code>
            </li>
          ))}
        </ul>
      )}
      {finding.evidence.length > EVIDENCE_PREVIEW && (
        <button type="button" className="button button--quiet button--small" onClick={() => setOpen(!open)}>
          {open ? "Show less" : `Show ${finding.evidence.length - EVIDENCE_PREVIEW} more`}
        </button>
      )}
    </li>
  );
}

export default function FindingNotes({ findings }: { findings: Finding[] }) {
  if (!findings.length) {
    return <p className="notes__empty">Nothing unusual found here.</p>;
  }
  return (
    <ul className="notes">
      {findings.map((finding) => (
        <FindingNote key={finding.rule_id} finding={finding} />
      ))}
    </ul>
  );
}
