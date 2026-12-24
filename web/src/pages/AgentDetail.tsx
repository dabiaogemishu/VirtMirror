import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { fmtTime, kindZh, statusZh } from "../lib/labels";

export default function AgentDetail() {
  const { id } = useParams();
  const [data, setData] = useState<any>(null);
  const [msg, setMsg] = useState("");
  useEffect(() => {
    if (!id) return;
    api(`/api/agents/${id}`).then(setData).catch(e => setMsg(e.message));
  }, [id]);
  async function aiReview() {
    setMsg("审查中…");
    try {
      const res = await api<any>("/api/ai/review", { method: "POST", body: JSON.stringify({ scope: "agent", agent_id: id }) });
      setMsg(res.summary || res.error || res.status);
    } catch (e: any) { setMsg(e.message); }
  }
  if (!data) return <p className="muted">{msg || "加载中…"}</p>;
  const a = data.agent || {};
  const ht = data.host_traffic?.traffic || {};
  return (
    <div>
      <div className="page-head">
        <div>
          <div className="muted"><Link to="/agents">宿主机</Link> / {a.hostname}</div>
          <h2>{a.hostname}</h2>
          <p className="muted">版本 {a.agent_version || "—"} · 最后见面 {fmtTime(a.last_seen_at)}</p>
        </div>
        <button onClick={aiReview}>AI 审查此宿主机</button>
      </div>
      {msg && <div className="panel">{msg}</div>}
      {!ht.conntrack_available && <div className="limit">{ht.limitation || "该宿主机尚未提供 conntrack 流量观测。"}</div>}
      {ht.host_process_note && <div className="limit">{ht.host_process_note}</div>}
      <div className="panel">
        <strong>宿主机关注进程</strong>
        <table>
          <thead><tr><th>PID</th><th>名称</th><th>路径</th><th>标记</th></tr></thead>
          <tbody>
            {(ht.host_processes || []).map((p: any) => (
              <tr key={p.pid}><td>{p.pid}</td><td>{p.name}</td><td className="mono">{p.exe || "—"}</td><td>{(p.flags || []).join(", ")}</td></tr>
            ))}
          </tbody>
        </table>
        {(ht.host_processes || []).length === 0 && <div className="empty">本次没有命中关注名单的宿主机进程</div>}
      </div>
      <div className="panel">
        <strong>实例</strong>
        <table>
          <thead><tr><th>名称</th><th>类型</th><th>状态</th></tr></thead>
          <tbody>
            {(data.guests || []).map((g: any) => (
              <tr key={g.guest_id}>
                <td><Link to={`/guest?agent_id=${encodeURIComponent(g.agent_id)}&guest_id=${encodeURIComponent(g.guest_id)}`}>{g.name}</Link></td>
                <td>{kindZh[g.kind] || g.kind}</td>
                <td>{statusZh[g.status] || g.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
