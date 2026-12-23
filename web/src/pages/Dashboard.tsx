import { useEffect, useState } from "react";
import { api } from "../api/client";

export default function Dashboard() {
  const [stats, setStats] = useState<any>(null);
  const [ai, setAi] = useState<any>(null);
  useEffect(() => {
    api("/api/dashboard").then(setStats).catch(console.error);
    api("/api/ai/status").then(setAi).catch(() => setAi({ enabled: false }));
  }, []);
  if (!stats) return <p className="muted">加载中…</p>;
  return (
    <div>
      <h2>总览</h2>
      <div className="cards">
        <div className="card"><div className="label">宿主机 Agent</div><div className="value">{stats.agents}</div></div>
        <div className="card"><div className="label">实例</div><div className="value">{stats.guests}</div></div>
        <div className="card"><div className="label">未关闭规则发现</div><div className="value">{stats.open_findings}</div></div>
        <div className="card"><div className="label">高危/严重</div><div className="value">{stats.high_findings}</div></div>
        <div className="card"><div className="label">24h 变更</div><div className="value">{stats.changes_24h}</div></div>
      </div>
      <div className="panel">
        <strong>AI 深度审查：</strong>{" "}
        {ai?.enabled ? <span className="ok">已启用（{ai.default_profile || "已配置"}）</span> : <span className="muted">未启用 — 规则引擎仍正常工作</span>}
        <div className="muted" style={{ marginTop: 8 }}>{ai?.note}</div>
      </div>
    </div>
  );
}
