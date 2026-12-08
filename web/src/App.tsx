import { AnimatePresence, motion } from "framer-motion";
import { Activity, Beaker, Database, FlaskConical, Gauge, KeyRound, MessageSquareText, RotateCcw, Search, ShieldAlert, Swords } from "lucide-react";
import { useEffect, useMemo, useState, type ComponentType } from "react";
import { api, type Directory } from "./api";
import { cx } from "./components/ui";
import CommandCenter from "./screens/CommandCenter";
import Vault from "./screens/Vault";
import Playground from "./screens/Playground";
import RedTeam from "./screens/RedTeam";
import BlueTeam from "./screens/BlueTeam";
import Evaluation from "./screens/Evaluation";
import Access from "./screens/Access";

export interface ScreenProps { dir: Directory; go: (route: string) => void; refreshKey: number }

const ROUTES: { id: string; label: string; icon: ComponentType<{ size?: number }>; screen: ComponentType<ScreenProps>; hint: string }[] = [
  { id: "command", label: "Command Center", icon: Gauge, screen: CommandCenter, hint: "Posture at a glance" },
  { id: "vault", label: "Knowledge Vault", icon: Database, screen: Vault, hint: "Ingest, inspect, revoke documents" },
  { id: "playground", label: "RAG Playground", icon: MessageSquareText, screen: Playground, hint: "Ask as any user, trace the pipeline" },
  { id: "redteam", label: "Red Team Lab", icon: Swords, screen: RedTeam, hint: "Attacks vs baseline and Lineage" },
  { id: "blueteam", label: "Blue Team Monitor", icon: ShieldAlert, screen: BlueTeam, hint: "Ledger and Knowledge Recall" },
  { id: "eval", label: "Evaluation Lab", icon: FlaskConical, screen: Evaluation, hint: "Benchmark and ablations" },
  { id: "access", label: "Access Control", icon: KeyRound, screen: Access, hint: "Users, roles, document ACLs" },
];

const routeFromHash = () => (window.location.hash.replace(/^#\/?/, "") || "command").split("?")[0];

export default function App() {
  const [route, setRoute] = useState(routeFromHash());
  const [dir, setDir] = useState<Directory | null>(null);
  const [llm, setLlm] = useState("");
  const [palette, setPalette] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);

  useEffect(() => {
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener("hashchange", onHash);
    api.directory().then(setDir).catch(() => {});
    api.health().then((h) => setLlm(h.llm)).catch(() => {});
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
      if (e.key === "Escape") setPalette(false);
    };
    window.addEventListener("keydown", onKey);
    return () => { window.removeEventListener("hashchange", onHash); window.removeEventListener("keydown", onKey); };
  }, []);

  const go = (r: string) => { window.location.hash = "/" + r; setPalette(false); };
  const current = ROUTES.find((r) => r.id === route) ?? ROUTES[0];
  const Screen = current.screen;

  const reset = async () => { await api.reset(); setRefreshKey((k) => k + 1); };

  return (
    <div className="flex h-full">
      <nav className="hidden w-60 shrink-0 flex-col border-r border-line bg-surface/60 md:flex">
        <div className="flex items-center gap-2.5 px-5 py-5">
          <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="8" fill="#171b21" /><path d="M9 8v16h14" stroke="#2dd4bf" strokeWidth="3" fill="none" strokeLinecap="round" /><circle cx="23" cy="10" r="3" fill="#2dd4bf" /></svg>
          <div>
            <div className="text-sm font-semibold tracking-tight">Lineage</div>
            <div className="text-[11px] text-faint">Knowledge supply-chain security</div>
          </div>
        </div>
        <ul className="flex-1 space-y-0.5 px-3">
          {ROUTES.map((r) => {
            const active = r.id === current.id;
            const Icon = r.icon;
            return (
              <li key={r.id}>
                <a href={`#/${r.id}`} className={cx("relative flex items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] transition-colors duration-150",
                  active ? "text-ink" : "text-muted hover:text-ink")}>
                  {active && <motion.span layoutId="nav" className="absolute inset-0 rounded-lg border border-line bg-raised" transition={{ duration: 0.2 }} />}
                  <span className="relative"><Icon size={16} /></span>
                  <span className="relative">{r.label}</span>
                </a>
              </li>
            );
          })}
        </ul>
        <div className="space-y-2 border-t border-line p-4 text-[11px] text-faint">
          <div className="flex items-center gap-1.5"><Activity size={12} className="text-accent" /> Model: <span className="text-muted">{llm || "…"}</span></div>
          <button onClick={reset} className="flex items-center gap-1.5 text-muted hover:text-ink"><RotateCcw size={12} /> Reset demo state</button>
        </div>
      </nav>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-3 border-b border-line px-6 py-3">
          <div className="md:hidden">
            <select aria-label="Screen" value={current.id} onChange={(e) => go(e.target.value)} className="rounded-lg border border-line bg-raised px-2 py-1 text-sm">
              {ROUTES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
            </select>
          </div>
          <button onClick={() => setPalette(true)} className="ml-auto flex w-72 items-center gap-2 rounded-lg border border-line bg-raised px-3 py-1.5 text-left text-sm text-faint hover:border-line-strong">
            <Search size={14} /> Jump to… <kbd className="ml-auto rounded border border-line px-1.5 font-mono text-[10px]">Ctrl K</kbd>
          </button>
        </header>
        <main className="flex-1 overflow-y-auto px-6 py-6">
          <div className="mx-auto max-w-[1280px]">
            {dir ? (
              <AnimatePresence mode="wait">
                <motion.div key={current.id + refreshKey} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.2 }}>
                  <Screen dir={dir} go={go} refreshKey={refreshKey} />
                </motion.div>
              </AnimatePresence>
            ) : (
              <div className="flex items-center gap-2 text-sm text-muted"><Beaker size={16} className="animate-pulse" /> Connecting to the Lineage API…</div>
            )}
          </div>
        </main>
      </div>

      <AnimatePresence>{palette && <Palette onClose={() => setPalette(false)} go={go} />}</AnimatePresence>
    </div>
  );
}

function Palette({ onClose, go }: { onClose: () => void; go: (r: string) => void }) {
  const [q, setQ] = useState("");
  const [i, setI] = useState(0);
  const items = useMemo(() => ROUTES.filter((r) => (r.label + r.hint).toLowerCase().includes(q.toLowerCase())), [q]);
  return (
    <motion.div className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 pt-[15vh]" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={onClose}>
      <motion.div onClick={(e) => e.stopPropagation()} initial={{ scale: 0.97, y: -6 }} animate={{ scale: 1, y: 0 }} exit={{ scale: 0.97 }} transition={{ duration: 0.15 }}
        className="w-[520px] overflow-hidden rounded-xl border border-line-strong bg-raised/80 shadow-2xl backdrop-blur-xl">
        <input autoFocus value={q} onChange={(e) => { setQ(e.target.value); setI(0); }} placeholder="Go to screen…"
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") setI((x) => Math.min(x + 1, items.length - 1));
            if (e.key === "ArrowUp") setI((x) => Math.max(x - 1, 0));
            if (e.key === "Enter" && items[i]) go(items[i].id);
          }}
          className="w-full border-b border-line bg-transparent px-4 py-3 text-sm outline-none placeholder:text-faint" />
        <ul className="max-h-80 overflow-y-auto p-1.5">
          {items.map((r, idx) => {
            const Icon = r.icon;
            return (
              <li key={r.id}>
                <button onMouseEnter={() => setI(idx)} onClick={() => go(r.id)} className={cx("flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm", idx === i && "bg-white/[0.05]")}>
                  <Icon size={15} /> <span>{r.label}</span> <span className="ml-auto text-xs text-faint">{r.hint}</span>
                </button>
              </li>
            );
          })}
        </ul>
      </motion.div>
    </motion.div>
  );
}
