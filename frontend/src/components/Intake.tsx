"use client";

import { useId, useRef, useState, type DragEvent, type FormEvent } from "react";

import { formatBytes } from "@/lib/format";

export type Submission = { kind: "file"; file: File } | { kind: "text"; text: string };

interface Props {
  maxBytes: number;
  busy: boolean;
  error?: string;
  onSubmit: (submission: Submission) => void;
}

const OUTLOOK_MSG_MAGIC = [0xd0, 0xcf, 0x11, 0xe0];

async function looksLikeOutlookMsg(file: File): Promise<boolean> {
  const head = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  return OUTLOOK_MSG_MAGIC.every((byte, i) => head[i] === byte);
}

export default function Intake({ maxBytes, busy, error, onSubmit }: Props) {
  const [mode, setMode] = useState<"file" | "text">("file");
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [dragging, setDragging] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const ids = { file: useId(), text: useId(), hint: useId(), error: useId() };

  async function accept(candidate: File | undefined | null) {
    setLocalError(null);
    if (!candidate) return;
    if (candidate.size === 0) {
      setLocalError("That file is empty.");
      return;
    }
    if (candidate.size > maxBytes) {
      setLocalError(`That file is ${formatBytes(candidate.size)}. The limit is ${formatBytes(maxBytes)}.`);
      return;
    }
    if (await looksLikeOutlookMsg(candidate)) {
      setLocalError("This is an Outlook .msg file. Save the email as .eml, or paste its message source instead.");
      return;
    }
    setFile(candidate);
  }

  function onDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    setDragging(false);
    if (busy) return;
    void accept(event.dataTransfer.files?.[0]);
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    setLocalError(null);
    if (mode === "file") {
      if (!file) {
        setLocalError("Choose an .eml file first.");
        return;
      }
      onSubmit({ kind: "file", file });
    } else {
      const trimmed = text.trim();
      if (!trimmed) {
        setLocalError("Paste the message source first.");
        return;
      }
      if (new TextEncoder().encode(trimmed).length > maxBytes) {
        setLocalError(`The pasted source is larger than ${formatBytes(maxBytes)}.`);
        return;
      }
      onSubmit({ kind: "text", text: trimmed });
    }
  }

  const shownError = localError ?? error;
  const ready = mode === "file" ? Boolean(file) : text.trim().length > 0;

  return (
    <form className="intake" onSubmit={submit} aria-describedby={shownError ? ids.error : undefined}>
      <h1 className="intake__title">Check a suspicious email</h1>
      <p className="intake__lead">
        Drop the .eml file or paste the message source. You&apos;ll get a verdict and the evidence behind it:
        sender checks, SPF, DKIM and DMARC, every link and attachment, and threat-intel matches.
      </p>

      <div className="switch" role="tablist" aria-label="How to provide the email">
        <button
          type="button"
          role="tab"
          id={`${ids.file}-tab`}
          aria-selected={mode === "file"}
          aria-controls={`${ids.file}-panel`}
          className="switch__option"
          onClick={() => setMode("file")}
        >
          Upload file
        </button>
        <button
          type="button"
          role="tab"
          id={`${ids.text}-tab`}
          aria-selected={mode === "text"}
          aria-controls={`${ids.text}-panel`}
          className="switch__option"
          onClick={() => setMode("text")}
        >
          Paste source
        </button>
      </div>

      {mode === "file" ? (
        <div role="tabpanel" id={`${ids.file}-panel`} aria-labelledby={`${ids.file}-tab`}>
          <label
            htmlFor={ids.file}
            className={`dropzone${dragging ? " dropzone--active" : ""}${file ? " dropzone--filled" : ""}`}
            onDragOver={(event) => {
              event.preventDefault();
              if (!busy) setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            <svg aria-hidden="true" viewBox="0 0 64 48" className="dropzone__art">
              <rect x="2" y="2" width="60" height="44" rx="4" fill="none" stroke="currentColor" strokeWidth="2.5" />
              <path d="M4 6l28 21L60 6" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinejoin="round" />
            </svg>
            {file ? (
              <span className="dropzone__file">
                <span className="dropzone__name">{file.name}</span>
                <span className="dropzone__meta">{formatBytes(file.size)}. Choose or drop another file to replace it.</span>
              </span>
            ) : (
              <span className="dropzone__copy">
                <span className="dropzone__headline">Drop an .eml file here</span>
                <span className="dropzone__meta">
                  or <span className="dropzone__link">choose a file</span>. Up to {formatBytes(maxBytes)}.
                </span>
              </span>
            )}
            <input
              ref={inputRef}
              id={ids.file}
              type="file"
              accept=".eml,.txt,message/rfc822,text/plain"
              className="visually-hidden"
              aria-describedby={ids.hint}
              disabled={busy}
              onChange={(event) => {
                void accept(event.target.files?.[0]);
                event.target.value = "";
              }}
            />
          </label>
          <p id={ids.hint} className="hint">
            Outlook .msg files are not supported. Save the email as .eml or use Paste source.
          </p>
        </div>
      ) : (
        <div role="tabpanel" id={`${ids.text}-panel`} aria-labelledby={`${ids.text}-tab`}>
          <label htmlFor={ids.text} className="field-label">
            Message source, including all headers
          </label>
          <textarea
            id={ids.text}
            className="source-input"
            value={text}
            onChange={(event) => setText(event.target.value)}
            spellCheck={false}
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="off"
            disabled={busy}
            placeholder={"Received: from mail.example.net …\nFrom: Example <sender@example.net>\nSubject: …\n\nMessage body…"}
          />
        </div>
      )}

      {shownError && (
        <p id={ids.error} className="alert" role="alert">
          {shownError}
        </p>
      )}

      <div className="intake__actions">
        <button type="submit" className="button button--primary" disabled={busy || !ready}>
          {busy ? "Analyzing…" : "Analyze email"}
        </button>
        {mode === "file" && file && !busy && (
          <button type="button" className="button button--quiet" onClick={() => setFile(null)}>
            Remove file
          </button>
        )}
        {busy && (
          <span className="progress" role="status">
            Checking headers, authentication, links, attachments and threat intel. This can take a few seconds.
          </span>
        )}
      </div>
    </form>
  );
}
