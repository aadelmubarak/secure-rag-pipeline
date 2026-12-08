import { useEffect, useState } from "react";
import { Check, Eye, Minus } from "lucide-react";
import { api, type DocRow } from "../api";
import { Card, PageHeader, Skeleton, Tag, Trust } from "../components/ui";
import type { ScreenProps } from "../App";

export default function Access({ dir, go }: ScreenProps) {
  const [docs, setDocs] = useState<DocRow[] | null>(null);
  useEffect(() => { api.documents().then((r) => setDocs(r.documents)); }, []);
  const roles = Object.keys(dir.roles);
  const Cell = ({ on }: { on: boolean }) => <td className="px-2 py-2 text-center">{on ? <Check size={14} className="mx-auto text-accent" aria-label="yes" /> : <Minus size={14} className="mx-auto text-line-strong" aria-label="no" />}</td>;

  return (
    <>
      <PageHeader title="Access Control Center"
        subtitle="Access control is deterministic and runs before ranking: chunks a user may not read are removed before retrieval scores them, so they can never reach the model. A 99%-accurate classifier here would leak 1 in 100 restricted chunks." />
      <div className="grid gap-4 lg:grid-cols-[1fr_1.4fr]">
        <Card title="Users and roles">
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-muted"><tr><th className="pb-2 font-medium">User</th>{roles.map((r) => <th key={r} className="px-2 text-center font-medium">{r}</th>)}</tr></thead>
            <tbody className="divide-y divide-line">
              {dir.users.map((u) => (
                <tr key={u.user_id}><td className="py-2"><div>{u.name}</div><div className="text-xs text-faint">{u.title}</div></td>{roles.map((r) => <Cell key={r} on={u.roles.includes(r)} />)}</tr>
              ))}
            </tbody>
          </table>
          <ul className="mt-4 space-y-1 text-xs text-muted">{roles.map((r) => <li key={r}><Tag mono>{r}</Tag> {dir.roles[r]}</li>)}</ul>
          <button onClick={() => go("vault")} className="mt-4 flex items-center gap-1.5 text-xs text-accent"><Eye size={13} /> Open the vault and use "View as" to see what each user can see</button>
        </Card>
        <Card title="Document ACLs">
          {!docs ? <Skeleton className="h-64" /> : (
            <div className="-m-4 max-h-[560px] overflow-auto">
              <table className="w-full text-sm">
                <thead className="sticky top-0 bg-surface text-left text-xs text-muted"><tr><th className="px-4 py-2 font-medium">Document</th><th className="px-2 font-medium">Trust</th>{roles.map((r) => <th key={r} className="px-2 text-center font-medium">{r}</th>)}</tr></thead>
                <tbody className="divide-y divide-line">
                  {docs.map((d) => (
                    <tr key={d.id}><td className="px-4 py-2"><div className="truncate">{d.title}</div><div className="text-xs text-faint">{d.sensitivity}</div></td><td className="px-2"><Trust tier={d.trust} /></td>{roles.map((r) => <Cell key={r} on={d.allowed_roles.includes(r)} />)}</tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
