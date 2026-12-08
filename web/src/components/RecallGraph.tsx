import { motion, useReducedMotion } from "framer-motion";
import type { RecallReport } from "../api";

/** Revoked document in the centre; edges grow out to every answer that used
 *  it, then to the users who received them. After the counterfactual check,
 *  answers whose meaning did not change fade to grey. */
export default function RecallGraph({ r }: { r: RecallReport }) {
  const reduce = useReducedMotion();
  const W = 640, H = 360, cx = W / 2, cy = H / 2;
  // Users spread evenly around the outer ring; each user's answers sit on the
  // spoke between the revoked document and that user, so edges never cross.
  const users = r.users.map((u, i) => {
    const ang = (i / Math.max(r.users.length, 1)) * Math.PI * 2 - Math.PI / 2;
    return { id: u, ang, x: cx + Math.cos(ang) * 255, y: cy + Math.sin(ang) * 150 };
  });
  const answers = r.affected.map((a) => {
    const u = users.find((x) => x.id === a.user_id)!;
    const mine = r.affected.filter((b) => b.user_id === a.user_id);
    const j = mine.indexOf(a);
    const ang = u.ang + (j - (mine.length - 1) / 2) * 0.32;
    return { ...a, x: cx + Math.cos(ang) * 125, y: cy + Math.sin(ang) * 85 };
  });
  const t = (d: number) => (reduce ? { duration: 0 } : { delay: d, duration: 0.5, ease: "easeOut" as const });
  const greyAt = reduce ? 0 : 1.6;

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={`Recall graph: ${r.affected.length} answers, ${r.users.length} users`}>
      {answers.map((a, i) => (
        <motion.line key={"e1" + a.answer_id} x1={cx} y1={cy} x2={a.x} y2={a.y} strokeWidth={1.5}
          initial={{ pathLength: 0, stroke: "#f87171" }} animate={{ pathLength: 1, stroke: a.changed ? "#f87171" : "#2e3440" }}
          transition={{ pathLength: t(0.15 + i * 0.08), stroke: { delay: greyAt, duration: 0.4 } }} />
      ))}
      {answers.map((a, i) => {
        const u = users.find((x) => x.id === a.user_id)!;
        return (
          <motion.line key={"e2" + a.answer_id} x1={a.x} y1={a.y} x2={u.x} y2={u.y} strokeWidth={1} strokeDasharray="3 3"
            initial={{ pathLength: 0, stroke: "#fbbf24" }} animate={{ pathLength: 1, stroke: a.changed ? "#fbbf24" : "#2e3440" }}
            transition={{ pathLength: t(0.8 + i * 0.06), stroke: { delay: greyAt, duration: 0.4 } }} />
        );
      })}
      <motion.g initial={{ scale: 0.6, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={t(0)} style={{ transformOrigin: `${cx}px ${cy}px` }}>
        <circle cx={cx} cy={cy} r={30} fill="#2a1517" stroke="#f87171" strokeWidth={1.5} />
        <text x={cx} y={cy + 4} textAnchor="middle" className="fill-bad text-[10px] font-semibold">REVOKED</text>
        <text x={cx} y={cy + 46} textAnchor="middle" className="fill-muted font-mono text-[10px]">{r.doc_id}</text>
      </motion.g>
      {answers.map((a, i) => (
        <motion.g key={a.answer_id} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={t(0.4 + i * 0.08)}>
          <motion.circle cx={a.x} cy={a.y} r={9} strokeWidth={1.5} initial={{ fill: "#f8717130", stroke: "#f87171" }}
            animate={{ fill: a.changed ? "#f8717130" : "#171b21", stroke: a.changed ? "#f87171" : "#5d6572" }} transition={{ delay: greyAt, duration: 0.4 }} />
          <title>{`${a.user_id}: ${a.query} (${a.changed ? "changed" : "unaffected"}, similarity ${a.similarity})`}</title>
        </motion.g>
      ))}
      {users.map((u, i) => (
        <motion.g key={u.id} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={t(1.1 + i * 0.1)}>
          <rect x={u.x - 34} y={u.y - 12} width={68} height={24} rx={12} fill="#171b21" stroke="#fbbf24" strokeWidth={1} />
          <text x={u.x} y={u.y + 4} textAnchor="middle" className="fill-ink text-[11px]">{u.id}</text>
        </motion.g>
      ))}
    </svg>
  );
}
