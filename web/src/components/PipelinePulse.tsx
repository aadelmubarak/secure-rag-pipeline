import { motion, useReducedMotion } from "framer-motion";

const STAGES = ["Intake", "Sign", "Strip", "Scan", "Classify", "Radar", "ACL", "Retrieve", "Context", "LLM", "Output", "Ledger"];

/** A thin strip showing queries flowing through the 12 stages. Dots move
 *  only when real answers exist, one dot per recent answer. */
export default function PipelinePulse({ count }: { count: number }) {
  const reduce = useReducedMotion();
  const dots = Math.min(count, 6);
  return (
    <div className="relative overflow-hidden rounded-xl border border-line bg-surface px-4 py-3">
      <div className="mb-2 flex items-center justify-between text-xs text-muted">
        <span>Pipeline pulse</span>
        <span className="text-faint">ingestion → query path → ledger</span>
      </div>
      <div className="relative">
        <div className="absolute left-0 right-0 top-[7px] h-px bg-line" />
        <div className="relative grid" style={{ gridTemplateColumns: `repeat(${STAGES.length}, minmax(0,1fr))` }}>
          {STAGES.map((s) => (
            <div key={s} className="flex flex-col items-center gap-1.5">
              <span className="h-[15px] w-[15px] rounded-full border border-line-strong bg-raised" />
              <span className="text-[10px] text-faint">{s}</span>
            </div>
          ))}
        </div>
        {!reduce && Array.from({ length: dots }).map((_, i) => (
          <motion.span key={i} className="absolute top-[4px] h-[7px] w-[7px] rounded-full bg-accent shadow-[0_0_10px_#2dd4bf]"
            initial={{ left: "0%", opacity: 0 }} animate={{ left: ["0%", "100%"], opacity: [0, 1, 1, 0] }}
            transition={{ duration: 1.5, delay: i * 0.25, ease: "easeInOut" }} />
        ))}
      </div>
    </div>
  );
}
