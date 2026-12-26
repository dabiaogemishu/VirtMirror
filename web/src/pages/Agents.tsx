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
          <p className="muted">最近联系包含心跳。网络覆盖显示最近快照中可归属流量的实例数，截断样本可能缺少连接。</p>
        </div>
      </div>
      <div className="panel">
        <table>
          <thead><tr><th>主机名</th><th>版本</th><th>能力</th><th>实例</th><th>发现</th><th>网络覆盖</th><th>最近快照</th><th>最近联系</th><th></th></tr></thead>
          <tbody>
            {rows.map(r => (
              <tr key={r.id}>
                <td>
                  <Link to={`/agents/${r.id}`}>{r.hostname}</Link>{r.group && <span className="badge">{r.group}</span>}<div className="muted mono">{r.id.slice(-8)}</div>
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
                <td>
                  {r.sample_total == null ? "等待快照" : r.observed + " / " + r.sample_total}
                  {r.inventory_ok === false && <div className="muted">清单不完整</div>}
                  {r.truncated > 0 && <div className="muted">{r.truncated} 个样本截断</div>}
                  {r.errors > 0 && <div className="muted">{r.errors} 项采集异常</div>}
                </td>
                <td>{r.collected_at ? fmtTime(r.collected_at) : "—"}</td>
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
