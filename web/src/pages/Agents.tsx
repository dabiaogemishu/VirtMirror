import { useEffect, useState } from "react";
import { api } from "../api/client";

export default function Agents() {
  const [rows, setRows] = useState<any[]>([]);
  const load = () => api<any[]>("/api/agents").then(setRows);
  useEffect(() => { load().catch(console.error); }, []);
  async function revoke(id: string) {
    if (!confirm("确认吊销该 Agent？")) return;
    await api(`/api/agents/${id}/revoke`, { method: "POST", body: "{}" });
    load();
  }
  return (
    <div>
      <h2>宿主机 / Agent</h2>
      <div className="panel">
        <table>
          <thead><tr><th>主机名</th><th>ID</th><th>能力</th><th>实例</th><th>发现</th><th>最后见面</th><th></th></tr></thead>
          <tbody>
            {rows.map(r => (
              <tr key={r.id}>
                <td>{r.hostname}{r.revoked_at && <span className="badge failed">已吊销</span>}</td>
                <td className="mono">{r.id}</td>
                <td>
                  {r.has_incus && <span className="badge">Incus</span>}{" "}
                  {r.has_libvirt && <span className="badge">libvirt</span>}{" "}
                  {r.has_qemu && <span className="badge">QEMU</span>}
                </td>
                <td>{r.guest_count}</td>
                <td>{r.open_findings}</td>
                <td>{r.last_seen_at || "—"}</td>
                <td>{!r.revoked_at && <button className="danger" onClick={() => revoke(r.id)}>吊销</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
