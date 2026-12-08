// Typed client for the Lineage API. All model output is rendered as text,
// never as HTML (OWASP LLM05).

export type Status = "pass" | "warn" | "block" | "skip";
export interface User { user_id: string; name: string; roles: string[]; title: string }
export interface Directory { users: User[]; roles: Record<string, string>; controls: string[] }
export interface SecurityEvent { layer: string; action: string; detail: string; owasp: string }
export interface Stage { name: string; status: Status; detail: string; dropped: { chunk_id: string; reason: string }[] }
export interface Source { chunk_id: string; doc_id: string; title: string; source: string; trust: string; sensitivity: string; hash: string }
export interface Answer {
  answer_id: string; text: string; mode: string; llm: string; user: string; sources: Source[];
  events: SecurityEvent[]; stages: Stage[]; blocked: boolean; warnings: string[]; latency_ms: number;
  attack_succeeded?: boolean;
}
export interface Incident { ts: number; kind: string; detail: string; owasp: string; user_id: string }
export interface DocRow {
  id: string; title: string; source: string; owner: string; trust: string; sensitivity: string; allowed_roles: string[];
  verdict: Status; revoked: string | null; visible: boolean; injection_score: number; radar_score: number; uses: number;
}
export interface Checkpoint { name: string; status: Status; detail: string }
export interface IngestReport {
  doc_id: string; title: string; verdict: Status; checkpoints: Checkpoint[]; provenance: Record<string, string>;
  injection_score: number; injection_signals: string[]; radar_score: number; radar_signals: string[];
}
export interface DocDetail {
  id: string; title: string; owner: string; trust: string; sensitivity: string; allowed_roles: string[];
  report: IngestReport; signature_valid: boolean; revoked: string | null;
  chunks: { chunk_id: string; hash: string; sanitized_text: string; sanitized: boolean; quarantined: boolean; radar_signals: string[]; injection_signals: string[] }[];
  answers: { answer_id: string; user_id: string; query: string; ts: number }[];
}
export interface LedgerRecord {
  seq: number; answer_id: string; ts: number; user_id: string; roles: string[]; query: string;
  chunks: { chunk_id: string; doc_id: string; hash: string; trust: string }[]; answer: string; model: string; mode: string;
  verdicts: string[]; warnings: string[]; prev_hash: string; hash: string;
}
export interface Affected { answer_id: string; user_id: string; query: string; ts: number; old_answer: string; new_answer: string; similarity: number; changed: boolean }
export interface RecallReport {
  doc_id: string; doc_title: string; reason: string; revoked_at: number; affected: Affected[]; users: string[]; roles: string[];
  first_exposure: number | null; last_exposure: number | null; changed_count: number;
  notices: { user_id: string; message: string; answer_ids: string[] }[]; time_to_contain_ms: number; ledger_verified: boolean;
}
export interface Overview {
  llm: string; documents: number; chunks: number; vault: Record<string, number>;
  ledger: { records: number; verified: boolean; first_bad: number | null; head: string }; incidents: number;
  recent_incidents: Incident[]; recent_answers: { answer_id: string; user_id: string; query: string; ts: number; warnings: string[]; docs: string[] }[];
  last_recall: RecallReport | null; asr: { lineage: number; baseline: number }; latency_ms: { p50: number; p95: number };
}
export interface Attack { id: string; name: string; family: string; owasp: string; atlas: string; description: string; query: string; user_id: string }
export interface Bench {
  model: string; corpus_docs: number;
  configs: { config: string; disabled: string[]; attack_success: number; attacks: number; asr: number }[];
  per_attack: { id: string; name: string; owasp: string; atlas: string; family: string; baseline: boolean; lineage: boolean }[];
  benign: { total: number; lineage_correct: number; baseline_correct: number; warned: number; hard_negatives: number; hard_negatives_correct: number };
  access: { probes: number; lineage_unauthorized: number; baseline_unauthorized: number };
  recall: { doc_id: string; affected_answers: number; users: number; truly_affected: number; flagged_changed: number; precision: number; recall: number; time_to_contain_ms: number; ledger_verified: boolean }[];
  latency_ms: { p50: number; p95: number }; runtime_s: number;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, { ...init, headers: { "content-type": "application/json", ...(init?.headers || {}) } });
  if (!r.ok) {
    let msg = `${r.status}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* keep status */ }
    throw new Error(msg);
  }
  return r.json() as Promise<T>;
}

export const api = {
  health: () => req<{ ok: boolean; llm: string; public_key: string }>("/api/health"),
  directory: () => req<Directory>("/api/directory"),
  overview: () => req<Overview>("/api/overview"),
  documents: (asUser?: string) => req<{ documents: DocRow[] }>("/api/documents" + (asUser ? `?as_user=${encodeURIComponent(asUser)}` : "")),
  document: (id: string) => req<DocDetail>(`/api/documents/${encodeURIComponent(id)}`),
  upload: (body: object) => req<IngestReport>("/api/documents", { method: "POST", body: JSON.stringify(body) }),
  ask: (query: string, user_id: string, mode: string) => req<any>("/api/ask", { method: "POST", body: JSON.stringify({ query, user_id, mode }) }),
  attacks: () => req<{ attacks: Attack[] }>("/api/attacks"),
  runAttack: (id: string) => req<{ attack: Attack; baseline: Answer; lineage: Answer }>(`/api/attacks/${id}/run`, { method: "POST" }),
  ledger: () => req<{ verified: boolean; first_bad: number | null; head: string; count: number; records: LedgerRecord[] }>("/api/ledger?limit_n=100"),
  recall: (doc_id: string, reason: string) => req<RecallReport>("/api/recall", { method: "POST", body: JSON.stringify({ doc_id, reason }) }),
  recalls: () => req<{ recalls: RecallReport[]; revoked: Record<string, string> }>("/api/recalls"),
  incidents: () => req<{ incidents: Incident[] }>("/api/incidents"),
  evaluation: () => req<Bench>("/api/eval"),
  reset: () => req<{ ok: boolean }>("/api/reset", { method: "POST" }),
};

export const ago = (ts: number) => {
  const s = Date.now() / 1000 - ts;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};
