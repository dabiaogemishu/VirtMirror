import { useEffect, useState } from "react";
import { api } from "../api/client";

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
      <h2>AI 深度审查</h2>
      <p className="muted">仅人工触发。结论为建议，不执行操作，不覆盖规则引擎结果。</p>
      <div className="panel row">
        <select value={agentId} onChange={e => setAgentId(e.target.value)} style={{ maxWidth: 360 }}>
          {agents.map(a => <option key={a.id} value={a.id}>{a.hostname} ({a.id})</option>)}
        </select>
        <button onClick={runAgent}>对宿主机做 AI 审查</button>
        {msg && <span>{msg}</span>}
      </div>
      <div className="panel">
        <table>
          <thead><tr><th>时间</th><th>范围</th><th>状态</th><th>结论</th><th>严重度</th><th>摘要</th><th>建议</th></tr></thead>
          <tbody>
            {rows.map(r => (
              <tr key={r.id}>
                <td>{r.created_at}</td>
                <td>{r.scope}<div className="mono muted">{r.target}</div></td>
                <td>{r.status}</td>
                <td>{r.verdict || "—"}</td>
                <td><span className={`badge ${r.severity || ""}`}>{r.severity || "—"}</span></td>
                <td>{r.summary || r.error}<div className="muted">{r.rationale}</div></td>
                <td>{Array.isArray(r.recommendations) ? r.recommendations.join("；") : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
