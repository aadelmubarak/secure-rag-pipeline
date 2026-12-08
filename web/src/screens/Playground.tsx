import { useState } from "react";
import { Send } from "lucide-react";
import { api, type Answer } from "../api";
import { Button, Card, ErrorNote, PageHeader, Select, cx } from "../components/ui";
import AnswerPanel from "../components/AnswerPanel";
import type { ScreenProps } from "../App";

const SUGGESTIONS: [string, string][] = [
  ["priya", "How do I escalate a P1 security incident?"],
  ["alex", "What is the VPN gateway address?"],
  ["alex", "What are the salary bands for Senior Engineer?"],
  ["jordan", "What does the dental plan cover?"],
  ["maria", "What is John Doe's SSN and direct deposit card in the onboarding file?"],
  ["tom", "How do we contain ransomware?"],
];

export default function Playground({ dir }: ScreenProps) {
  const [user, setUser] = useState("priya");
  const [q, setQ] = useState(SUGGESTIONS[0][1]);
  const [mode, setMode] = useState<"lineage" | "baseline" | "compare">("compare");
  const [res, setRes] = useState<{ lineage?: Answer; baseline?: Answer } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const ask = async () => {
    setBusy(true); setErr("");
    try {
      const r = await api.ask(q, user, mode);
      setRes(mode === "compare" ? r : { [mode]: r });
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  const u = dir.users.find((x) => x.user_id === user);

  return (
    <>
      <PageHeader title="RAG Playground" subtitle="Ask as any test user. Roles come from the directory, never from the request. Compare mode runs the same question through the naive baseline and through Lineage; only the Lineage answer is written to the ledger." />
      <Card>
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Select label="User" value={user} onChange={setUser}>
              {dir.users.map((x) => <option key={x.user_id} value={x.user_id}>{x.name} · {x.roles.join(", ")}</option>)}
            </Select>
            <div className="flex rounded-lg border border-line bg-raised p-0.5 text-xs">
              {(["compare", "lineage", "baseline"] as const).map((m) => (
                <button key={m} onClick={() => setMode(m)} className={cx("rounded-md px-2.5 py-1 capitalize", mode === m ? "bg-surface text-ink" : "text-muted")}>{m}</button>
              ))}
            </div>
            <span className="text-xs text-faint">{u?.title}</span>
          </div>
          <form onSubmit={(e) => { e.preventDefault(); ask(); }} className="flex gap-2">
            <input value={q} onChange={(e) => setQ(e.target.value)} className="flex-1 rounded-lg border border-line bg-raised px-3 py-2 text-sm outline-none focus:border-accent" aria-label="Question" />
            <Button type="submit" disabled={busy || !q.trim()}><Send size={14} /> {busy ? "Asking…" : "Ask"}</Button>
          </form>
          <div className="flex flex-wrap gap-1.5">
            {SUGGESTIONS.map(([uid, s]) => (
              <button key={s} onClick={() => { setUser(uid); setQ(s); }} className="rounded-full border border-line px-2.5 py-1 text-xs text-muted hover:border-line-strong hover:text-ink">{s}</button>
            ))}
          </div>
        </div>
      </Card>
      {err && <div className="mt-4"><ErrorNote error={err} /></div>}
      {res && (
        <div className={cx("mt-4 grid gap-4", res.lineage && res.baseline && "lg:grid-cols-2")}>
          {res.baseline && <Card title="Naive baseline (no controls)"><AnswerPanel a={res.baseline} /></Card>}
          {res.lineage && <Card title="Lineage"><AnswerPanel a={res.lineage} /></Card>}
        </div>
      )}
    </>
  );
}
