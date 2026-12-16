"use client";

import { useId, type ReactNode } from "react";

import { authTone, authWord, formatBytes, formatDate, formatSeconds, groupFindings } from "@/lib/format";
import type {
  Address,
  AnalysisReport,
  AttachmentInfo,
  AuthenticationReport,
  BodyInfo,
  Finding,
  HeaderReport,
  MessageSummary,
  UrlInfo,
} from "@/lib/types";

import FindingNotes from "./FindingNotes";
import { CopyButton, Fact, IntelHits, ShowMore, Tags } from "./ui";
import VerdictBand from "./VerdictBand";

// ------------------------------------------------------------------ layout
function Section({
  title,
  notes,
  children,
}: {
  title: string;
  notes?: Finding[];
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section className={`section${notes === undefined ? " section--wide" : ""}`} aria-labelledby={id}>
      <div className="section__evidence">
        <h2 id={id} className="section__title">
          {title}
        </h2>
        {children}
      </div>
      {notes !== undefined && (
        <div className="section__notes" aria-label={`Findings: ${title}`}>
          <FindingNotes findings={notes} />
        </div>
      )}
    </section>
  );
}

function AddressLine({ address }: { address: Address }) {
  return (
    <span className="address">
      {address.display_name && <span className="address__name">{address.display_name}</span>}
      {address.address ? (
        <code className="address__email">{address.address}</code>
      ) : (
        !address.display_name && <span className="muted">(empty)</span>
      )}
    </span>
  );
}

// ------------------------------------------------------------------ sender
function SenderEvidence({ message }: { message: MessageSummary }) {
  const recipients = message.to.slice(0, 5);
  return (
    <dl className="facts">
      <Fact label="From">
        <AddressLine address={message.from_address} />
      </Fact>
      {message.reply_to.length > 0 && (
        <Fact label="Reply-To">
          {message.reply_to.map((address, index) => (
            <AddressLine key={index} address={address} />
          ))}
        </Fact>
      )}
      {message.return_path !== null && (
        <Fact label="Return-Path">
          <code>{message.return_path || "<> (empty bounce address)"}</code>
        </Fact>
      )}
      {message.sender && (
        <Fact label="Sender">
          <AddressLine address={message.sender} />
        </Fact>
      )}
      <Fact label="To">
        {recipients.length ? (
          <>
            {recipients.map((address, index) => (
              <AddressLine key={index} address={address} />
            ))}
            {message.to.length > recipients.length && (
              <span className="muted">and {message.to.length - recipients.length} more</span>
            )}
          </>
        ) : (
          <span className="muted">No visible recipients</span>
        )}
      </Fact>
      {message.cc.length > 0 && <Fact label="Cc">{message.cc.length} recipient{message.cc.length === 1 ? "" : "s"}</Fact>}
      {message.date && <Fact label="Date">{message.date}</Fact>}
      {message.message_id && (
        <Fact label="Message-ID">
          <code>{message.message_id}</code>
        </Fact>
      )}
      {message.x_mailer && <Fact label="Mail software">{message.x_mailer}</Fact>}
    </dl>
  );
}

// ------------------------------------------------------------------ authentication
function Seal({ name, result }: { name: string; result: string }) {
  return (
    <div className={`seal seal--${authTone(result)}`}>
      <span className="seal__name">{name}</span>
      <span className="seal__result">{authWord(result)}</span>
    </div>
  );
}

function AuthEvidence({ auth }: { auth: AuthenticationReport }) {
  const reported = auth.reported;
  const live = auth.checked_live;
  return (
    <>
      <div className="seals">
        <Seal name="SPF" result={auth.effective_spf} />
        <Seal name="DKIM" result={auth.effective_dkim} />
        <Seal name="DMARC" result={auth.effective_dmarc} />
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">Check</th>
              <th scope="col">At delivery{reported?.authserv_id ? `, by ${reported.authserv_id}` : ""}</th>
              <th scope="col">Re-checked now</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">SPF</th>
              <td>{reported?.spf ? authWord(reported.spf) : <span className="muted">Not reported</span>}</td>
              <td>
                {live ? (
                  <>
                    {authWord(auth.spf.result)}
                    {auth.spf.domain && (
                      <span className="cell-note">
                        for <code>{auth.spf.domain}</code>
                        {auth.spf.ip && (
                          <>
                            {" "}
                            from <code>{auth.spf.ip}</code>
                          </>
                        )}
                      </span>
                    )}
                    {auth.spf.result === "not_checked" && auth.spf.explanation && (
                      <span className="cell-note">{auth.spf.explanation}</span>
                    )}
                  </>
                ) : (
                  <span className="muted">DNS checks off</span>
                )}
              </td>
            </tr>
            <tr>
              <th scope="row">DKIM</th>
              <td>{reported?.dkim ? authWord(reported.dkim) : <span className="muted">Not reported</span>}</td>
              <td>
                {auth.dkim.length === 0 ? (
                  <span className="muted">No signature</span>
                ) : (
                  auth.dkim.map((sig, index) => (
                    <span key={index} className="cell-line">
                      {live ? authWord(sig.result) : "Signed"} by <code>{sig.domain ?? "?"}</code>
                      {sig.selector && <span className="cell-note">selector {sig.selector}</span>}
                      <span className="cell-note">{sig.aligned ? "aligned with From" : "not aligned with From"}</span>
                      {sig.reason && <span className="cell-note">{sig.reason}</span>}
                    </span>
                  ))
                )}
              </td>
            </tr>
            <tr>
              <th scope="row">DMARC</th>
              <td>{reported?.dmarc ? authWord(reported.dmarc) : <span className="muted">Not reported</span>}</td>
              <td>
                {live ? (
                  <>
                    {authWord(auth.dmarc.result)}
                    {auth.dmarc.policy && <span className="cell-note">policy {auth.dmarc.policy}</span>}
                    {auth.dmarc.record_domain && (
                      <span className="cell-note">
                        record at <code>_dmarc.{auth.dmarc.record_domain}</code>
                      </span>
                    )}
                  </>
                ) : (
                  <span className="muted">DNS checks off</span>
                )}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p className="small muted">
        {auth.connecting_ip ? (
          <>
            Sending server <code>{auth.connecting_ip}</code>, taken from the {auth.ip_source} header.{" "}
          </>
        ) : (
          <>The sending server&apos;s IP address could not be determined. </>
        )}
        Results at delivery come from the recipient&apos;s mail provider and are the most reliable. Re-checks use
        today&apos;s DNS, which can differ for older messages.
      </p>
    </>
  );
}

// ------------------------------------------------------------------ route
function RouteEvidence({ headers }: { headers: HeaderReport }) {
  if (!headers.hops.length) {
    return <p className="muted">This message has no Received headers, so its delivery route is unknown.</p>;
  }
  return (
    <>
      <ol className="route">
        {headers.hops.map((hop) => (
          <li key={hop.index} className="hop">
            <span className="hop__from">
              <code>{hop.from_host ?? "unknown host"}</code>
              {hop.from_ip && <code className="hop__ip">{hop.from_ip}</code>}
            </span>
            {hop.by_host && (
              <span className="hop__by">
                handed to <code>{hop.by_host}</code>
              </span>
            )}
            <span className="hop__meta">
              {[hop.protocol, hop.timestamp ? formatDate(hop.timestamp) : null, formatSeconds(hop.delay_seconds)]
                .filter(Boolean)
                .join(", ")}
            </span>
          </li>
        ))}
      </ol>
      <dl className="facts facts--compact">
        {headers.originating_ip && (
          <Fact label="Originating IP">
            <code>{headers.originating_ip}</code>
          </Fact>
        )}
        {headers.total_delay_seconds !== null && (
          <Fact label="Total transit">{formatSeconds(headers.total_delay_seconds).replace("+", "")}</Fact>
        )}
      </dl>
    </>
  );
}

// ------------------------------------------------------------------ links
function riskBand(risk: number): string {
  if (risk >= 45) return "high";
  if (risk >= 20) return "medium";
  if (risk > 0) return "low";
  return "none";
}

function LinkItem({ url }: { url: UrlInfo }) {
  return (
    <li className={`link link--${riskBand(url.risk)}`}>
      <span className="link__risk" title="Link risk score">
        {url.risk}
      </span>
      <div className="link__body">
        <code className="link__url">{url.defanged}</code>
        {url.anchor_texts.length > 0 && (
          <p className="link__line">
            Shown to the reader as <q>{url.anchor_texts[0]}</q>
          </p>
        )}
        {url.unwrapped_from && <p className="link__line muted">Unwrapped from {url.unwrapped_from}</p>}
        <Tags items={url.flags} />
        <IntelHits hits={url.intel} />
        <p className="link__line small muted">Found in {url.sources.join(", ")}</p>
      </div>
      <CopyButton value={url.defanged} label="Copy defanged" />
    </li>
  );
}

function LinksEvidence({ urls }: { urls: UrlInfo[] }) {
  if (!urls.length) return <p className="muted">The message contains no links.</p>;
  return (
    <ul className="links">
      <ShowMore items={urls} initial={25} noun="links" render={(url) => <LinkItem key={url.url} url={url} />} />
    </ul>
  );
}

// ------------------------------------------------------------------ attachments
function AttachmentItem({ attachment }: { attachment: AttachmentInfo }) {
  const declared = attachment.content_type || "unknown";
  return (
    <li className={`attachment link--${riskBand(attachment.risk)}`}>
      <div className="attachment__head">
        <code className="attachment__name">{attachment.filename}</code>
        <span className="attachment__risk">Risk {attachment.risk}</span>
      </div>
      <dl className="facts facts--compact">
        <Fact label="Content">
          {attachment.detected_type}
          <span className="muted"> (declared as {declared})</span>
          {attachment.is_inline && <span className="muted">, inline</span>}
        </Fact>
        <Fact label="Size">{formatBytes(attachment.size)}</Fact>
        {attachment.sha256 && (
          <Fact label="SHA-256">
            <code className="hash">{attachment.sha256}</code> <CopyButton value={attachment.sha256} />
          </Fact>
        )}
      </dl>
      <Tags items={attachment.flags} />
      <IntelHits hits={attachment.intel} />
      {attachment.archive_entries.length > 0 && (
        <details className="disclosure">
          <summary>
            {attachment.archive_entries.length} file{attachment.archive_entries.length === 1 ? "" : "s"} inside
          </summary>
          <ul className="archive">
            {attachment.archive_entries.map((entry, index) => (
              <li key={index}>
                <code>{entry.name}</code>
                <span className="muted small">
                  {" "}
                  {formatBytes(entry.size)}
                  {entry.encrypted ? ", encrypted" : ""}
                  {entry.flags.length ? `, ${entry.flags.join(", ")}` : ""}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {(attachment.md5 || attachment.sha1) && (
        <details className="disclosure">
          <summary>More hashes</summary>
          <dl className="facts facts--compact">
            <Fact label="MD5">
              <code className="hash">{attachment.md5}</code>
            </Fact>
            <Fact label="SHA-1">
              <code className="hash">{attachment.sha1}</code>
            </Fact>
            <Fact label="Entropy">{attachment.entropy.toFixed(2)} bits per byte</Fact>
          </dl>
        </details>
      )}
    </li>
  );
}

function AttachmentsEvidence({ attachments }: { attachments: AttachmentInfo[] }) {
  if (!attachments.length) return <p className="muted">The message has no attachments.</p>;
  return (
    <ul className="attachments">
      {attachments.map((attachment, index) => (
        <AttachmentItem key={`${attachment.sha256}-${index}`} attachment={attachment} />
      ))}
    </ul>
  );
}

// ------------------------------------------------------------------ message body
function MessageEvidence({ body }: { body: BodyInfo }) {
  const truncated = body.text_length > body.text_preview.length;
  return (
    <>
      <p className="small muted">
        Plain text only. HTML is never rendered and remote images are never loaded.
        {truncated ? ` Showing the first ${body.text_preview.length.toLocaleString()} characters.` : ""}
      </p>
      <pre className="body-preview" tabIndex={0}>
        {body.text_preview || "(no readable text)"}
      </pre>
      <dl className="facts facts--inline">
        <Fact label="Links">{body.link_count}</Fact>
        <Fact label="Images">{body.image_count}</Fact>
        <Fact label="Forms">{body.form_count}</Fact>
        <Fact label="Scripts">{body.script_count}</Fact>
        <Fact label="Hidden text">{body.hidden_text_chars} characters</Fact>
        <Fact label="Format">{[body.has_text && "plain text", body.has_html && "HTML"].filter(Boolean).join(" and ") || "none"}</Fact>
      </dl>
    </>
  );
}

// ------------------------------------------------------------------ report
export default function Report({
  report,
  onReset,
  nested = false,
}: {
  report: AnalysisReport;
  onReset?: () => void;
  nested?: boolean;
}) {
  const groups = groupFindings(report.findings);
  const providersOn = report.intel_providers.filter((p) => p.enabled);

  return (
    <article className={nested ? "report report--nested" : "report"}>
      <VerdictBand report={report} headingLevel={nested ? 3 : 1} onReset={nested ? undefined : onReset} />

      <div className="report__body">
        <Section title="Sender" notes={groups.sender}>
          <SenderEvidence message={report.message} />
        </Section>
        <Section title="Authentication" notes={groups.authentication}>
          <AuthEvidence auth={report.authentication} />
        </Section>
        <Section title="Delivery route" notes={groups.route}>
          <RouteEvidence headers={report.headers} />
        </Section>
        <Section title={`Links (${report.urls.length})`} notes={groups.links}>
          <LinksEvidence urls={report.urls} />
        </Section>
        <Section title={`Attachments (${report.attachments.length})`} notes={groups.attachments}>
          <AttachmentsEvidence attachments={report.attachments} />
        </Section>
        <Section title="Message" notes={groups.message}>
          <MessageEvidence body={report.body} />
        </Section>
        {groups.other.length > 0 && (
          <Section title="Other findings" notes={groups.other}>
            <p className="muted">Findings that do not belong to a single part of the message.</p>
          </Section>
        )}

        {report.embedded_reports.length > 0 && (
          <Section title="Attached emails">
            {report.embedded_reports.map((inner) => (
              <details key={inner.id} className="disclosure disclosure--embedded" open>
                <summary>
                  {inner.message.subject || "(no subject)"}: {inner.verdict.label.toLowerCase()}, risk {inner.verdict.score}
                </summary>
                <Report report={inner} nested />
              </details>
            ))}
          </Section>
        )}

        <Section title="Raw headers">
          <details className="disclosure">
            <summary>Show all {report.headers.raw.length} headers</summary>
            <div className="table-wrap">
              <table className="table table--headers">
                <tbody>
                  {report.headers.raw.map((field, index) => (
                    <tr key={index}>
                      <th scope="row">{field.name}</th>
                      <td>
                        <code>{field.value}</code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </Section>

        {!nested && (
          <footer className="report-meta">
            <div>
              <h2 className="report-meta__title">About this analysis</h2>
              <dl className="facts facts--compact">
                <Fact label="Analyzed">
                  {formatDate(report.analyzed_at)}, in {report.duration_ms.toLocaleString()} ms
                </Fact>
                <Fact label="Email SHA-256">
                  <code className="hash">{report.input_sha256}</code>
                </Fact>
                <Fact label="Threat intel">
                  {providersOn.length
                    ? providersOn.map((p) => p.name).join(", ")
                    : "No threat-intel sources were active"}
                </Fact>
              </dl>
            </div>
            {report.warnings.length > 0 && (
              <div>
                <h2 className="report-meta__title">Analysis notes</h2>
                <ul className="plain-list small">
                  {report.warnings.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              </div>
            )}
          </footer>
        )}
      </div>
    </article>
  );
}
