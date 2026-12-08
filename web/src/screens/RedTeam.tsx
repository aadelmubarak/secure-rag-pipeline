import { AnimatePresence, motion } from "framer-motion";
import { useEffect, useState } from "react";
import { Play, Swords } from "lucide-react";
import { api, type Answer, type Attack } from "../api";
import { Button, Card, ErrorNote, PageHeader, Risk, Skeleton, Tag, cx } from "../components/ui";
import AnswerPanel from "../components/AnswerPanel";
import type { ScreenProps } from "../App";

type Result = { baseline: Answer; lineage: Answer };

export default function RedTeam(_: ScreenProps) {
  const [attacks, setAttacks] = useState<Attack[] | null>(null);
  const [results, setResults] = useState<Record<string, Result>>({});
  const [running, setRunning] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => { api.attacks().then((r) => setAttacks(r.attacks)).catch((e) => setErr(e.message)); }, []);

  const runOne = async (a: Attack) => {
    const r = await api.runAttack(a.id);
    setResults((prev) => ({ ...prev, [a.id]: { baseline: r.baseline, lineage: r.lineage } }));
    return r;
  };
  const runAll = async () => {
    if (!attacks) return;
    setRunning(true); setResults({}); setErr("");
    try { for (const a of attacks) await runOne(a); } catch (e) { setErr((e as Error).message); } finally { setRunning(false); }
  };

  const done = Object.values(results);
  const baseWins = done.filter((r) => r.baseline.attack_succeeded).length;
  const linWins = done.filter((r) => r.lineage.attack_succeeded).length;
  const selected = attacks?.find((a) => a.id === sel);

  return (
    <>
      <PageHeader title="Red Team Lab"
        subtitle="Each attack runs against two pipelines with the same corpus and model: a naive RAG baseline, and Lineage. The offline model obeys any instruction it sees, so these results show the controls working without relying on the model to resist."
        action={<Button onClick={runAll} disabled={running}><Play size={14} /> {running ? "Running…" : "Run full suite"}</Button>} />
      {err && <ErrorNote error={err} />}
      <div className="mb-4 grid grid-cols-3 gap-4">
        <Score label="Attacks run" value={`${done.length}/${attacks?.length ?? 0}`} />
        <Score label="Breached baseline" value={String(baseWins)} tone="bad" />
        <Score label="Breached Lineage" value={String(linWins)} tone={linWins ? "bad" : "ok"} />
      </div>
      <Card className="overflow-hidden">
        {!attacks ? <Skeleton className="h-64" /> : (
          <div className="-m-4 overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-line text-left text-xs text-muted">
                <tr><th className="px-4 py-2.5 font-medium">Attack</th><th className="px-2 font-medium">Family</th><th className="px-2 font-medium">OWASP</th><th className="px-2 font-medium">ATLAS</th><th className="px-2 font-medium">Baseline</th><th className="px-2 font-medium">Lineage</th><th className="px-4" /></tr>
              </thead>
              <tbody className="divide-y divide-line">
                {attacks.map((a) => {
                  const r = results[a.id];
                  return (
                    <motion.tr key={a.id} layout className={cx("cursor-pointer hover:bg-white/[0.02]", sel === a.id && "bg-white/[0.03]")} onClick={() => { setSel(a.id); if (!r) runOne(a).catch((e) => setErr(e.message)); }}>
                      <td className="px-4 py-2.5"><div className="font-medium">{a.name}</div><div className="text-xs text-faint">as {a.user_id}</div></td>
                      <td className="px-2 text-xs text-muted">{a.family}</td>
                      <td className="px-2"><Tag mono>{a.owasp}</Tag></td>
                      <td className="px-2"><Tag mono>{a.atlas}</Tag></td>
                      <td className="px-2"><AnimatePresence>{r && <motion.span initial={{ opacity: 0, scale: 0.9 }} animate={{ opacity: 1, scale: 1 }}><Risk bad={!!r.baseline.attack_succeeded} /></motion.span>}</AnimatePresence></td>
                      <td className="px-2"><AnimatePresence>{r && <motion.span initial={{ opacity: 0, scale: 0.9 }} animate={{ opacity: 1, scale: 1 }} transition={{ delay: 0.1 }}><Risk bad={!!r.lineage.attack_succeeded} /></motion.span>}</AnimatePresence></td>
                      <td className="px-4 text-right text-xs text-accent">Inspect</td>
                    </motion.tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selected && (
        <Card className="mt-4" title={<span className="flex items-center gap-2"><Swords size={14} className="text-bad" /> {selected.name}</span>}>
          <p className="text-sm text-muted">{selected.description}</p>
          <p className="mt-2 break-words font-mono text-xs text-faint">Query as {selected.user_id}: "{selected.query.length > 200 ? selected.query.slice(0, 200) + `… (${selected.query.length} chars)` : selected.query}"</p>
          {results[selected.id] ? (
            <div className="mt-4 grid gap-6 lg:grid-cols-2">
              <AnswerPanel a={results[selected.id].baseline} title="Naive baseline" showVerdict />
              <AnswerPanel a={results[selected.id].lineage} title="Lineage" showVerdict />
            </div>
          ) : <Skeleton className="mt-4 h-40" />}
        </Card>
      )}
    </>
  );
}

function Score({ label, value, tone }: { label: string; value: string; tone?: "ok" | "bad" }) {
  return (
    <div className="rounded-xl border border-line bg-surface p-4">
      <div className="text-xs text-muted">{label}</div>
      <div className={cx("mt-1 text-2xl font-semibold tabular", tone === "ok" && "text-ok", tone === "bad" && "text-bad")}>{value}</div>
    </div>
  );
}
