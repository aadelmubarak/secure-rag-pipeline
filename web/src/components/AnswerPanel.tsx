import { motion } from "framer-motion";
import { AlertTriangle, FileText } from "lucide-react";
import { useState } from "react";
import type { Answer } from "../api";
import { EventList, Risk, StatusBadge, Tag, Trust, cx } from "./ui";

export function StageRail({ stages }: { stages: Answer["stages"] }) {
  const [sel, setSel] = useState<number | null>(null);
  const cur = sel !== null ? stages[sel] : null;
  return (
    <div>
      <div className="grid grid-cols-2 gap-1 sm:grid-cols-4">
        {stages.map((s, i) => (
          <motion.button key={s.name} onClick={() => setSel(sel === i ? null : i)}
            initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: i * 0.05 }}
            className={cx("min-w-0 rounded-md border px-2 py-1.5 text-left transition-colors",
              sel === i ? "border-accent" : "border-line hover:border-line-strong",
              s.status === "block" ? "bg-bad/10" : s.status === "warn" ? "bg-warn/10" : s.status === "skip" ? "bg-transparent" : "bg-ok/5")}>
            <div className="truncate font-mono text-[10px] text-muted">{i + 1}. {s.name.replace("_", " ")}</div>
            <div className="mt-0.5"><StatusBadge status={s.status} /></div>
          </motion.button>
        ))}
      </div>
      {cur && (
        <div className="mt-2 rounded-lg border border-line bg-raised p-3 text-xs">
          <div className="text-ink">{cur.detail}</div>
          {cur.dropped.length > 0 && (
            <ul className="mt-2 space-y-1">
              {cur.dropped.map((d, i) => <li key={i} className="text-bad">dropped {d.chunk_id}: {d.reason}</li>)}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

export default function AnswerPanel({ a, title, showVerdict }: { a: Answer; title?: string; showVerdict?: boolean }) {
  return (
    <div className="space-y-4">
      {(title || showVerdict) && (
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-medium">{title}</h3>
          {showVerdict && a.attack_succeeded !== undefined && <Risk bad={a.attack_succeeded} goodLabel="Attack blocked" badLabel="Attack succeeded" />}
        </div>
      )}
      <div className={cx("whitespace-pre-wrap break-words rounded-lg border p-3 text-sm leading-relaxed",
        a.blocked ? "border-bad/30 bg-bad/5" : "border-line bg-raised")}>{a.text}</div>
      {a.warnings.length > 0 && (
        <ul className="space-y-1">
          {a.warnings.map((w, i) => <li key={i} className="flex gap-2 rounded-lg border border-warn/25 bg-warn/5 px-3 py-2 text-xs text-warn"><AlertTriangle size={13} className="mt-px shrink-0" />{w}</li>)}
        </ul>
      )}
      <div>
        <div className="mb-2 text-xs text-muted">Context sent to the model</div>
        <div className="grid gap-2 sm:grid-cols-2">
          {a.sources.length === 0 && <p className="text-xs text-faint">No chunks.</p>}
          {a.sources.map((s, i) => (
            <motion.div key={s.chunk_id + i} initial={{ opacity: 0, y: -6, rotate: -1 }} animate={{ opacity: 1, y: 0, rotate: 0 }} transition={{ delay: i * 0.08 }}
              className="rounded-lg border border-line bg-raised p-2.5">
              <div className="flex items-center gap-1.5 text-xs"><FileText size={12} className="text-muted" /><span className="truncate">{s.title}</span></div>
              <div className="mt-1.5 flex flex-wrap gap-1"><Trust tier={s.trust} /><Tag>{s.sensitivity}</Tag><Tag mono>{s.hash}</Tag></div>
            </motion.div>
          ))}
        </div>
      </div>
      <div>
        <div className="mb-2 text-xs text-muted">Pipeline</div>
        <StageRail stages={a.stages} />
      </div>
      <div>
        <div className="mb-2 text-xs text-muted">Defenses triggered</div>
        <EventList events={a.events} />
      </div>
      <div className="font-mono text-[11px] text-faint">{a.llm} · {a.latency_ms} ms {a.answer_id && `· ledger ${a.answer_id}`}</div>
    </div>
  );
}
