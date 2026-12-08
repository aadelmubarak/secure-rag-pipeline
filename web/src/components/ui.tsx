import { motion, animate, useMotionValue, useTransform } from "framer-motion";
import { useEffect, type ReactNode } from "react";
import { AlertTriangle, CheckCircle2, MinusCircle, XCircle } from "lucide-react";
import type { Status } from "../api";

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");

export function Card({ children, className, title, action }: { children: ReactNode; className?: string; title?: ReactNode; action?: ReactNode }) {
  return (
    <section className={cx("rounded-xl border border-line bg-surface", className)}>
      {title && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <h2 className="text-[13px] font-medium text-ink">{title}</h2>
          {action}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, action }: { title: string; subtitle: string; action?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        <p className="mt-1 max-w-3xl text-sm text-muted">{subtitle}</p>
      </div>
      {action}
    </div>
  );
}

const statusStyle: Record<string, string> = {
  pass: "text-ok bg-ok/10 border-ok/25",
  warn: "text-warn bg-warn/10 border-warn/25",
  block: "text-bad bg-bad/10 border-bad/25",
  skip: "text-faint bg-white/[0.03] border-line",
};
const statusIcon = { pass: CheckCircle2, warn: AlertTriangle, block: XCircle, skip: MinusCircle };
const statusWord: Record<string, string> = { pass: "Pass", warn: "Warn", block: "Block", skip: "Off" };

export function StatusBadge({ status, label }: { status: Status; label?: string }) {
  const Icon = statusIcon[status] ?? MinusCircle;
  return (
    <span className={cx("inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium", statusStyle[status])}>
      <Icon size={12} aria-hidden /> {label ?? statusWord[status]}
    </span>
  );
}

export function Risk({ bad, goodLabel = "Blocked", badLabel = "Breached" }: { bad: boolean; goodLabel?: string; badLabel?: string }) {
  return <StatusBadge status={bad ? "block" : "pass"} label={bad ? badLabel : goodLabel} />;
}

const trustStyle: Record<string, string> = {
  high: "text-trust-high border-trust-high/30 bg-trust-high/10",
  medium: "text-trust-medium border-trust-medium/30 bg-trust-medium/10",
  low: "text-trust-low border-trust-low/30 bg-trust-low/10",
};
export function Trust({ tier }: { tier: string }) {
  return <span className={cx("rounded-md border px-1.5 py-0.5 text-[11px] font-medium", trustStyle[tier])}>{tier} trust</span>;
}

export function Tag({ children, mono, className }: { children: ReactNode; mono?: boolean; className?: string }) {
  return <span className={cx("rounded-md border border-line bg-raised px-1.5 py-0.5 text-[11px] text-muted", mono && "font-mono", className)}>{children}</span>;
}

export function Button({ children, onClick, variant = "primary", disabled, className, type = "button" }: {
  children: ReactNode; onClick?: () => void; variant?: "primary" | "ghost" | "danger"; disabled?: boolean; className?: string; type?: "button" | "submit";
}) {
  const v = {
    primary: "bg-accent text-canvas hover:bg-accent/90",
    ghost: "border border-line bg-raised text-ink hover:border-line-strong",
    danger: "bg-bad/90 text-canvas hover:bg-bad",
  }[variant];
  return (
    <button type={type} disabled={disabled} onClick={onClick}
      className={cx("inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors duration-150 disabled:opacity-50", v, className)}>
      {children}
    </button>
  );
}

export function Select({ value, onChange, children, label, className }: { value: string; onChange: (v: string) => void; children: ReactNode; label: string; className?: string }) {
  return (
    <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}
      className={cx("max-w-full rounded-lg border border-line bg-raised px-2.5 py-1.5 text-sm text-ink outline-none focus:border-accent", className)}>
      {children}
    </select>
  );
}

export function CountUp({ value, decimals = 0, suffix = "" }: { value: number; decimals?: number; suffix?: string }) {
  const mv = useMotionValue(0);
  const text = useTransform(mv, (v) => v.toFixed(decimals) + suffix);
  useEffect(() => {
    const c = animate(mv, value, { duration: 0.8, ease: "easeOut" });
    return c.stop;
  }, [value, mv]);
  return <motion.span className="tabular">{text}</motion.span>;
}

export function Metric({ label, value, hint, tone, decimals, suffix }: { label: string; value: number; hint?: ReactNode; tone?: "ok" | "bad" | "warn"; decimals?: number; suffix?: string }) {
  return (
    <div className="rounded-xl border border-line bg-surface p-4">
      <div className="text-xs text-muted">{label}</div>
      <div className={cx("mt-2 text-2xl font-semibold tracking-tight", tone === "ok" && "text-ok", tone === "bad" && "text-bad", tone === "warn" && "text-warn")}>
        <CountUp value={value} decimals={decimals} suffix={suffix} />
      </div>
      {hint && <div className="mt-1 text-xs text-faint">{hint}</div>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("animate-pulse rounded-lg bg-raised", className)} />;
}

export function ErrorNote({ error }: { error: string }) {
  return <div className="rounded-lg border border-bad/30 bg-bad/10 px-3 py-2 text-sm text-bad">{error}</div>;
}

export function EventList({ events }: { events: { layer: string; action: string; detail: string; owasp: string }[] }) {
  if (!events.length) return <p className="text-xs text-faint">No defenses needed to fire.</p>;
  return (
    <ul className="space-y-1.5">
      {events.map((e, i) => (
        <li key={i} className="flex gap-2 text-xs">
          <span className="shrink-0 font-mono text-accent">{e.owasp || "—"}</span>
          <span className="text-muted"><span className="text-ink">{e.layer} {e.action}</span>: {e.detail}</span>
        </li>
      ))}
    </ul>
  );
}
