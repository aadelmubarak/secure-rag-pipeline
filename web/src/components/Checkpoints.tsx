import { motion } from "framer-motion";
import type { Checkpoint } from "../api";
import { StatusBadge } from "./ui";

/** Checkpoint chips a document passes through on ingest; each resolves in turn. */
export default function Checkpoints({ items, animate = false }: { items: Checkpoint[]; animate?: boolean }) {
  return (
    <ol className="space-y-2">
      {items.map((c, i) => (
        <motion.li key={c.name} initial={animate ? { opacity: 0, x: -8 } : false} animate={{ opacity: 1, x: 0 }}
          transition={{ delay: animate ? i * 0.18 : 0, duration: 0.25 }}
          className="flex items-start gap-3 rounded-lg border border-line bg-raised px-3 py-2">
          <span className="w-24 shrink-0 font-mono text-xs text-muted">{c.name}</span>
          <StatusBadge status={c.status} />
          <span className="min-w-0 text-xs text-muted">{c.detail}</span>
        </motion.li>
      ))}
    </ol>
  );
}
