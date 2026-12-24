import { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import { fmtTime } from "../lib/labels";

const diffZh: Record<string, string> = {
  listen: "监听",
  connect: "目标",
  before_status: "原状态",
  after_status: "新状态",
  before_proxies: "原转发数",
  after_proxies: "新转发数",
  before_mounts: "原挂载数",
  after_mounts: "新挂载数",
};

const kindZh: Record<string, string> = {
  created: "新增",
  deleted: "删除",
  changed: "配置变更",
  status_changed: "状态变更",
  exposure_opened: "新开放暴露",
};

export default function Changes() {
  const [rows, setRows] = useState<any[]>([]);
  const [kind, setKind] = useState("");
  useEffect(() => { api<any[]>("/api/changes").then(setRows).catch(console.error); }, []);
  const filtered = useMemo(() => rows.filter(c => !kind || c.kind === kind), [rows, kind]);
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>变更追踪</h2>
          <p className="muted">仅在完整可信清单上判定实例消失，避免采集失败被当成删除。</p>
        </div>
      </div>
      <div className="toolbar">
        <select value={kind} onChange={e => setKind(e.target.value)}>
          <option value="">全部类型</option>
          {Object.entries(kindZh).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </div>
      <div className="panel table-wrap">
        <table>
          <thead><tr><th>类型</th><th>摘要</th><th>实例</th><th>时间</th></tr></thead>
          <tbody>
            {filtered.map(c => (
              <tr key={c.id}>
                <td><span className="badge">{kindZh[c.kind] || c.kind}</span></td>
                <td>{c.summary}{c.diff && <div className="muted">{typeof c.diff === "object" ? Object.entries(c.diff).map(([k,v]) => `${diffZh[k] || k}=${v}`).join("，") : String(c.diff)}</div>}</td>
                <td>{c.guest_name || "—"}</td>
                <td>{fmtTime(c.detected_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length === 0 && <div className="empty">没有匹配的变更</div>}
      </div>
    </div>
  );
}
