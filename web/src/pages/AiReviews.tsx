import { useEffect, useState } from "react";
import { api } from "../api/client";
import { fmtTime, sevZh } from "../lib/labels";

export default function AiReviews() {
  const [rows, setRows] = useState<any[]>([]);
  const [agents, setAgents] = useState<any[]>([]);
  const [agentId, setAgentId] = useState("");
  const [msg, setMsg] = useState("");
  const load = () => api<any[]>("/api/ai/reviews").then(setRows);
  useEffect(() => {
    load().catch(console.error);
    api<any[]>("/api/agents").then(a => { setAgents(a); if (a[0]) setAgentId(a[0].id); });
  }, []);
  async function runAgent() {
    if (!agentId) return;
    setMsg("审查中…");
    try {
      const res = await api<any>("/api/ai/review", { method: "POST", body: JSON.stringify({ scope: "agent", agent_id: agentId }) });
      setMsg(res.summary || res.error || res.status);
      load();
    } catch (e: any) { setMsg(e.message); }
  }
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>AI 深度审查</h2>
          <p className="muted">仅人工触发。结论为建议，不执行处置，不覆盖规则引擎结果。</p>
        </div>
      </div>
      <div className="panel row">
        <select value={agentId} onChange={e => setAgentId(e.target.value)} style={{ maxWidth: 360 }}>
          {agents.map(a => <option key={a.id} value={a.id}>{a.hostname} ({a.id})</option>)}
        </select>
        <button onClick={runAgent}>对宿主机做 AI 审查</button>
        {msg && <span>{msg}</span>}
      </div>
      <div className="panel">
        <table>
          <thead><tr><th>时间</th><th>范围</th><th>状态</th><th>结论</th><th>严重度</th><th>摘要</th></tr></thead>
          <tbody>
            {rows.map(r => (
              <tr key={r.id}>
                <td>{fmtTime(r.created_at)}</td>
                <td>{r.scope}<div className="mono muted">{r.target}</div></td>
                <td>{r.status}</td>
                <td>{r.verdict || "—"}</td>
                <td><span className={`badge ${r.severity || ""}`}>{sevZh[r.severity] || r.severity || "—"}</span></td>
                <td>{r.summary || r.error}<div className="muted">{r.rationale}</div>
                  {Array.isArray(r.recommendations) && r.recommendations.length > 0 && <div className="muted">{r.recommendations.join("；")}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && <div className="empty">还没有 AI 审查记录。配置模型后可人工触发。</div>}
      </div>
    </div>
  );
}
