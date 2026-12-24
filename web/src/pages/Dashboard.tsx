import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { catZh, fmtTime, sevZh } from "../lib/labels";

const changeZh: Record<string, string> = {
  created: "新增",
  deleted: "删除",
  changed: "配置变更",
  status_changed: "状态变更",
  exposure_opened: "新开放暴露",
};

export default function Dashboard() {
  const [stats, setStats] = useState<any>(null);
  const [ai, setAi] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [changes, setChanges] = useState<any[]>([]);
  useEffect(() => {
    api("/api/dashboard").then(setStats).catch(console.error);
    api("/api/ai/status").then(setAi).catch(() => setAi({ enabled: false }));
    api<any[]>("/api/findings?open=true").then(r => setFindings(r.slice(0, 8))).catch(() => {});
    api<any[]>("/api/changes").then(r => setChanges(r.slice(0, 8))).catch(() => {});
  }, []);
  if (!stats) return <p className="muted">加载中…</p>;
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>总览</h2>
          <p className="muted">规则结论、流量观测与 AI 建议分开显示。采集为分钟级只读快照。</p>
        </div>
      </div>
      <div className="cards">
        <div className="card"><div className="label">宿主机 Agent</div><div className="value">{stats.agents}</div></div>
        <div className="card"><div className="label">实例</div><div className="value">{stats.guests}</div></div>
        <div className="card"><div className="label">未关闭发现</div><div className="value">{stats.open_findings}</div></div>
        <div className="card"><div className="label">高危 / 严重</div><div className="value">{stats.high_findings}</div></div>
        <div className="card"><div className="label">待人工复核</div><div className="value">{stats.pending_reviews ?? "—"}</div></div>
        <div className="card"><div className="label">24h 变更</div><div className="value">{stats.changes_24h}</div></div>
      </div>
      <div className="panel">
        <strong>AI 深度审查：</strong>{" "}
        {ai?.enabled ? <span className="ok">已启用（{ai.default_profile || "已配置"}）</span> : <span className="muted">未启用 — 规则引擎仍正常工作</span>}
        <div className="muted" style={{ marginTop: 8 }}>{ai?.note}</div>
      </div>
      <div className="split">
        <div className="panel">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <strong>最近规则发现</strong>
            <Link to="/findings">全部</Link>
          </div>
          {findings.length === 0 && <div className="empty">暂无未关闭发现</div>}
          <table>
            <tbody>
              {findings.map(f => (
                <tr key={f.id}>
                  <td><span className={`badge ${f.severity}`}>{sevZh[f.severity] || f.severity}</span></td>
                  <td>{f.title}<div className="muted">{catZh[f.category] || f.category} · {f.guest_name || "宿主机"}</div></td>
                  <td className="muted">{fmtTime(f.detected_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <strong>最近变更</strong>
            <Link to="/changes">全部</Link>
          </div>
          {changes.length === 0 && <div className="empty">暂无变更</div>}
          <table>
            <tbody>
              {changes.map(c => (
                <tr key={c.id}>
                  <td><span className="badge">{changeZh[c.kind] || c.kind}</span></td>
                  <td>{c.summary}</td>
                  <td className="muted">{fmtTime(c.detected_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
