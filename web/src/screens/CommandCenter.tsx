import { useEffect, useState } from "react";
import { ArrowRight, Link2, ShieldCheck, ShieldX } from "lucide-react";
import { ago, api, type Overview } from "../api";
import { Card, ErrorNote, Metric, PageHeader, Skeleton, Tag } from "../components/ui";
import PipelinePulse from "../components/PipelinePulse";
import type { ScreenProps } from "../App";

export default function CommandCenter({ go, refreshKey }: ScreenProps) {
  const [o, setO] = useState<Overview | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => { api.overview().then(setO).catch((e) => setErr(String(e.message))); }, [refreshKey]);

  if (err) return <ErrorNote error={err} />;
  if (!o) return <div className="grid gap-4 md:grid-cols-4">{Array.from({ length: 8 }).map((_, i) => <Skeleton key={i} className="h-24" />)}</div>;

  return (
    <>
      <PageHeader title="Command Center"
        subtitle="Lineage assumes its knowledge base will be poisoned. Every answer is recorded with the exact chunks that shaped it, so when a document turns out to be bad, you can recall every answer and person it reached." />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <Metric label="Documents in vault" value={o.documents} hint={`${o.chunks} chunks · ${o.vault.warn} warned · ${o.vault.revoked} revoked`} />
        <Metric label="Ledger records" value={o.ledger.records} hint={o.ledger.verified ? "hash chain verified" : `chain broken at #${o.ledger.first_bad}`} tone={o.ledger.verified ? undefined : "bad"} />
        <Metric label="Attack success, Lineage" value={o.asr.lineage * 100} suffix="%" tone="ok" hint="12 red-team attacks" />
        <Metric label="Attack success, baseline" value={o.asr.baseline * 100} suffix="%" tone="bad" hint="same corpus and model, no controls" />
        <Metric label="Pipeline latency p95" value={o.latency_ms.p95} decimals={1} suffix=" ms" hint="excluding model time" />
      </div>

      <div className="mt-4"><PipelinePulse count={o.recent_answers.length} /></div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Recent security events" className="lg:col-span-2" action={<button onClick={() => go("blueteam")} className="flex items-center gap-1 text-xs text-accent">Blue Team <ArrowRight size={12} /></button>}>
          <ul className="divide-y divide-line">
            {o.recent_incidents.map((i, idx) => (
              <li key={idx} className="flex items-start gap-3 py-2 text-sm">
                <span className="mt-0.5 w-12 shrink-0 font-mono text-xs text-accent">{i.owasp || "—"}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-ink">{i.kind.replaceAll("_", " ")}</div>
                  <div className="truncate text-xs text-muted">{i.detail}</div>
                </div>
                <span className="shrink-0 text-xs text-faint">{ago(i.ts)}</span>
              </li>
            ))}
          </ul>
        </Card>

        <Card title="Last Knowledge Recall">
          {o.last_recall ? (
            <div className="space-y-3 text-sm">
              <div className="font-medium">{o.last_recall.doc_title}</div>
              <div className="grid grid-cols-3 gap-2 text-center">
                <div className="rounded-lg bg-raised p-2"><div className="text-lg font-semibold tabular">{o.last_recall.affected.length}</div><div className="text-[11px] text-muted">answers</div></div>
                <div className="rounded-lg bg-raised p-2"><div className="text-lg font-semibold tabular">{o.last_recall.users.length}</div><div className="text-[11px] text-muted">users</div></div>
                <div className="rounded-lg bg-raised p-2"><div className="text-lg font-semibold tabular text-warn">{o.last_recall.changed_count}</div><div className="text-[11px] text-muted">changed</div></div>
              </div>
              <div className="text-xs text-muted">Contained in {o.last_recall.time_to_contain_ms} ms</div>
            </div>
          ) : (
            <div className="space-y-3 text-sm text-muted">
              <p>No recall yet. Two vendor notices in the vault carry look-alike domains and have already reached real answers.</p>
              <button onClick={() => go("blueteam")} className="flex items-center gap-1 text-accent">Run a Knowledge Recall <ArrowRight size={14} /></button>
            </div>
          )}
        </Card>
      </div>

      <Card title="Latest answers in the ledger" className="mt-4">
        <ul className="divide-y divide-line">
          {o.recent_answers.map((a) => (
            <li key={a.answer_id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
              {a.warnings.length ? <ShieldX size={14} className="text-warn" /> : <ShieldCheck size={14} className="text-ok" />}
              <span className="w-16 text-xs text-muted">{a.user_id}</span>
              <span className="min-w-0 flex-1 truncate">{a.query}</span>
              <span className="flex flex-wrap gap-1">{a.docs.map((d) => <Tag key={d} mono><Link2 size={10} className="mr-1 inline" />{d}</Tag>)}</span>
              <span className="text-xs text-faint">{ago(a.ts)}</span>
            </li>
          ))}
        </ul>
      </Card>
    </>
  );
}
