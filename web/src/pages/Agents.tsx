import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { fmtTime } from "../lib/labels";

export default function Agents() {
  const [rows, setRows] = useState<any[]>([]);
  const load = () => api<any[]>("/api/agents").then(setRows);
  useEffect(() => { load().catch(console.error); }, []);
  async function revoke(id: string) {
    if (!confirm("确认吊销该 Agent？吊销后该节点上报会被拒绝。")) return;
    await api(`/api/agents/${id}/revoke`, { method: "POST", body: "{}" });
    load();
  }
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>宿主机 / Agent</h2>
          <p className="muted">Agent 主动出站上报。离线与数据过期应分开看最后见面时间。</p>
        </div>
      </div>
      <div className="panel">
        <table>
          <thead><tr><th>主机名</th><th>版本</th><th>能力</th><th>实例</th><th>发现</th><th>最后见面</th><th></th></tr></thead>
          <tbody>
            {rows.map(r => (
              <tr key={r.id}>
                <td>
                  <Link to={`/agents/${r.id}`}>{r.hostname}</Link>
                  {r.revoked_at && <span className="badge failed">已吊销</span>}
                  <div className="mono muted">{r.id}</div>
                </td>
                <td>{r.agent_version || "—"}</td>
                <td>
                  {r.has_incus && <span className="badge">Incus</span>}{" "}
                  {r.has_libvirt && <span className="badge">libvirt</span>}{" "}
                  {r.has_qemu && <span className="badge">QEMU</span>}
                </td>
                <td>{r.guest_count}</td>
                <td>{r.open_findings}</td>
                <td>{fmtTime(r.last_seen_at)}</td>
                <td>{!r.revoked_at && <button className="danger" onClick={() => revoke(r.id)}>吊销</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
