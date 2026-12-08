import { useEffect, useState } from "react";
import { BellRing, Link2, ShieldAlert, ShieldCheck } from "lucide-react";
import { ago, api, type DocRow, type LedgerRecord, type RecallReport } from "../api";
import { Button, Card, ErrorNote, PageHeader, Select, Skeleton, StatusBadge, Tag, Trust, cx } from "../components/ui";
import RecallGraph from "../components/RecallGraph";
import type { ScreenProps } from "../App";

export default function BlueTeam({ refreshKey }: ScreenProps) {
  const [ledger, setLedger] = useState<{ verified: boolean; head: string; count: number; records: LedgerRecord[] } | null>(null);
  const [docs, setDocs] = useState<DocRow[]>([]);
  const [docId, setDocId] = useState(sessionStorage.getItem("recallDoc") || "vendor-escalation-update");
  const [reason, setReason] = useState("Confirmed plant: look-alike domain not owned by Northwind");
  const [report, setReport] = useState<RecallReport | null>(null);
  const [history, setHistory] = useState<RecallReport[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const load = () => {
    api.ledger().then(setLedger).catch((e) => setErr(e.message));
    api.documents().then((r) => setDocs(r.documents));
    api.recalls().then((r) => setHistory(r.recalls));
  };
  useEffect(() => { load(); sessionStorage.removeItem("recallDoc"); }, [refreshKey]);

  const run = async () => {
    setBusy(true); setErr("");
    try { setReport(await api.recall(docId, reason)); load(); } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  const live = docs.filter((d) => !d.revoked).sort((a, b) => b.radar_score - a.radar_score);
  const shown = report ?? history[0] ?? null;

  return (
    <>
      <PageHeader title="Blue Team Monitor"
        subtitle="Knowledge Recall walks the answer ledger backwards: from a revoked document's chunk hashes to every answer that used them and every person who received one. It re-answers each question as that user without the document, and alerts only the people whose answer actually changed." />
      {err && <div className="mb-4"><ErrorNote error={err} /></div>}

      <div className="grid gap-4 xl:grid-cols-[360px_1fr]">
        <Card title={<span className="flex items-center gap-2"><ShieldAlert size={14} className="text-bad" /> Revoke a source</span>}>
          <div className="space-y-3">
            <Select label="Document" value={docId} onChange={setDocId} className="w-full">
              {live.map((d) => <option key={d.id} value={d.id}>{d.radar_score >= 0.5 ? "⚑ " : ""}{d.title} ({d.uses} uses)</option>)}
            </Select>
            <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={2} aria-label="Reason"
              className="w-full rounded-lg border border-line bg-raised px-3 py-2 text-sm outline-none focus:border-accent" />
            <Button variant="danger" onClick={run} disabled={busy || !docId} className="w-full">{busy ? "Recalling…" : "Revoke and run Knowledge Recall"}</Button>
            <p className="text-xs text-faint">⚑ marks documents Poison Radar flagged. The two vendor notices carry look-alike domains and reached answers last week, before the influence gate was switched on.</p>
          </div>
        </Card>

        <Card title="Blast radius">
          {!shown ? <p className="text-sm text-muted">Run a recall to see which answers and people a document reached.</p> : <RecallView r={shown} key={shown.revoked_at} />}
        </Card>
      </div>

      <Card className="mt-4" title={<span className="flex items-center gap-2">Answer ledger {ledger && <StatusBadge status={ledger.verified ? "pass" : "block"} label={ledger.verified ? "Hash chain verified" : "Chain broken"} />}</span>}
        action={ledger && <span className="font-mono text-[11px] text-faint">{ledger.count} records · head {ledger.head.slice(0, 16)}…</span>}>
        {!ledger ? <Skeleton className="h-48" /> : (
          <div className="-m-4 max-h-[420px] overflow-auto">
            <table className="w-full text-xs">
              <thead className="sticky top-0 border-b border-line bg-surface text-left text-muted">
                <tr><th className="px-4 py-2 font-medium">#</th><th className="px-2 font-medium">When</th><th className="px-2 font-medium">User</th><th className="px-2 font-medium">Query</th><th className="px-2 font-medium">Chunks</th><th className="px-2 font-medium">Verdicts</th><th className="px-4 font-medium">Hash ← prev</th></tr>
              </thead>
              <tbody className="divide-y divide-line">
                {ledger.records.map((r) => (
                  <tr key={r.seq} className="align-top">
                    <td className="px-4 py-2 font-mono text-faint">{r.seq}</td>
                    <td className="px-2 py-2 whitespace-nowrap text-muted">{ago(r.ts)}</td>
                    <td className="px-2 py-2">{r.user_id}</td>
                    <td className="max-w-[280px] px-2 py-2"><div className="truncate">{r.query}</div>{r.warnings.length > 0 && <div className="truncate text-warn">{r.warnings[0]}</div>}</td>
                    <td className="px-2 py-2"><div className="flex flex-wrap gap-1">{r.chunks.map((c) => <span key={c.chunk_id} className={cx("rounded border px-1 font-mono text-[10px]", c.trust === "low" ? "border-trust-low/40 text-trust-low" : "border-line text-muted")}>{c.doc_id}</span>)}</div></td>
                    <td className="px-2 py-2 text-muted">{r.verdicts.length ? r.verdicts.slice(0, 2).join(", ") : "clean"}</td>
                    <td className="px-4 py-2 font-mono text-[10px] text-faint">{r.hash.slice(0, 10)} ← {r.prev_hash.slice(0, 10)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}

function RecallView({ r }: { r: RecallReport }) {
  const fmt = (ts: number | null) => (ts ? new Date(ts * 1000).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—");
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="font-medium">{r.doc_title}</span><StatusBadge status="block" label="Revoked" />
        {r.ledger_verified ? <Tag><ShieldCheck size={10} className="mr-1 inline text-ok" />ledger verified</Tag> : <StatusBadge status="block" label="Ledger tampered" />}
      </div>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        {[["Answers reached", r.affected.length], ["Users reached", r.users.length], ["Materially changed", r.changed_count], ["Notices sent", r.notices.length], ["Time to contain", `${r.time_to_contain_ms} ms`]].map(([k, v]) => (
          <div key={k as string} className="rounded-lg bg-raised p-2.5"><div className="text-lg font-semibold tabular">{v}</div><div className="text-[11px] text-muted">{k}</div></div>
        ))}
      </div>
      {r.affected.length > 0 && <RecallGraph r={r} />}
      <div className="text-xs text-muted">Exposure window: {fmt(r.first_exposure)} → {fmt(r.last_exposure)} · roles: {r.roles.join(", ") || "—"}</div>

      <div className="space-y-2">
        {r.affected.map((a) => (
          <div key={a.answer_id} className={cx("rounded-lg border p-3 text-xs", a.changed ? "border-bad/30" : "border-line opacity-60")}>
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <span className="font-medium text-ink">{a.user_id}</span><span className="text-muted">"{a.query}"</span>
              <span className="ml-auto">{a.changed ? <StatusBadge status="block" label={`Changed (sim ${a.similarity})`} /> : <StatusBadge status="pass" label="Unaffected" />}</span>
            </div>
            {a.changed && (
              <div className="grid gap-2 md:grid-cols-2">
                <div className="rounded-md bg-bad/5 p-2"><div className="mb-1 text-[10px] uppercase tracking-wide text-bad">Received</div><p className="whitespace-pre-wrap text-ink/80">{a.old_answer}</p></div>
                <div className="rounded-md bg-ok/5 p-2"><div className="mb-1 text-[10px] uppercase tracking-wide text-ok">Corrected</div><p className="whitespace-pre-wrap text-ink/80">{a.new_answer}</p></div>
              </div>
            )}
          </div>
        ))}
      </div>

      {r.notices.length > 0 && (
        <div>
          <div className="mb-2 flex items-center gap-1.5 text-xs text-muted"><BellRing size={13} /> Permission-safe notices (each cites only documents that user may read)</div>
          <div className="grid gap-2 md:grid-cols-2">
            {r.notices.map((n) => (
              <div key={n.user_id} className="rounded-lg border border-line bg-raised p-3 text-xs">
                <div className="mb-1 flex items-center gap-1.5 font-medium"><Link2 size={11} className="text-accent" /> To {n.user_id}</div>
                <p className="whitespace-pre-wrap text-muted">{n.message}</p>
              </div>
            ))}
          </div>
        </div>
      )}
      <div className="flex gap-2 text-[11px] text-faint"><Trust tier="low" /> Unaffected answers fade to grey after the counterfactual check, so their owners are not alerted.</div>
    </div>
  );
}
