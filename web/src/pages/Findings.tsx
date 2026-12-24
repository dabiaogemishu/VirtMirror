import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { catZh, fmtTime, reviewZh, sevZh } from "../lib/labels";

const flagZh: Record<string, string> = {
  tmp_exe: "临时目录执行",
  deleted_exe: "可执行文件已删除",
  stratum_cmdline: "命令行含矿池地址",
};

function formatEvidence(ev: any): string {
  if (!ev) return "";
  if (Array.isArray(ev)) {
    return ev.map((x: any) => typeof x === "string" ? x : `${x.direction === "inbound" ? "入站" : x.direction === "outbound" ? "出站" : x.direction || ""} ${x.protocol || ""} ${x.remote_ip || ""}:${x.remote_port || ""} ${x.state || ""} ×${x.count || 1}`).join("；");
  }
  if (typeof ev === "object") {
    const labels: Record<string, string> = { exe: "路径", flags: "标记", host: "宿主机进程", name: "名称", pid: "PID", peers: "对端", port: "端口", process: "进程", connections: "连接数", dest_sample: "去向样例" };
    return Object.entries(ev).map(([k, v]) => {
      let val: any = v;
      if (k === "flags" && Array.isArray(v)) val = v.length ? v.map((f: string) => flagZh[f] || f).join("，") : "无";
      else if (k === "host") val = v ? "是" : "否";
      else if (Array.isArray(v)) val = v.join("，");
      return `${labels[k] || k}: ${val}`;
    }).join(" · ");
  }
  return String(ev);
}

export default function Findings() {
  const [rows, setRows] = useState<any[]>([]);
  const [sev, setSev] = useState("");
  const [cat, setCat] = useState("");
  const [st, setSt] = useState("");
  const [openOnly, setOpenOnly] = useState(true);
  const load = () => api<any[]>(`/api/findings?open=${openOnly}`).then(setRows);
  useEffect(() => { load().catch(console.error); }, [openOnly]);
  const filtered = useMemo(() => rows.filter(f =>
    (!sev || f.severity === sev) && (!cat || f.category === cat) && (!st || (f.review_status || "pending") === st)
  ), [rows, sev, cat, st]);
  async function review(id: number, status: string) {
    const note = status === "false_positive" ? prompt("误报依据（可选）") || "" : prompt("复核备注（可选）") || "";
    await api(`/api/findings/${id}/review`, { method: "POST", body: JSON.stringify({ status, note }) });
    load();
  }
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>规则引擎发现</h2>
          <p className="muted">本地规则结论，与 AI 建议相互独立。可人工确认、标记误报或已知悉。</p>
        </div>
      </div>
      <div className="toolbar">
        <select value={sev} onChange={e => setSev(e.target.value)}>
          <option value="">全部严重度</option>
          {Object.entries(sevZh).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select value={cat} onChange={e => setCat(e.target.value)}>
          <option value="">全部类别</option>
          {Object.entries(catZh).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select value={st} onChange={e => setSt(e.target.value)}>
          <option value="">全部复核状态</option>
          {Object.entries(reviewZh).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <label className="row muted"><input type="checkbox" checked={openOnly} onChange={e => setOpenOnly(e.target.checked)} style={{ width: "auto" }} /> 仅规则仍命中</label>
      </div>
      <div className="panel table-wrap">
        <table className="findings-table">
          <thead><tr><th>严重度</th><th>类别</th><th>发现</th><th>实例</th><th>复核</th><th>时间</th><th>操作</th></tr></thead>
          <tbody>
            {filtered.map(f => (
              <tr key={f.id}>
                <td><span className={`badge ${f.severity}`}>{sevZh[f.severity] || f.severity}</span></td>
                <td>{catZh[f.category] || f.category || "—"}</td>
                <td>
                  <strong>{f.title}</strong>
                  <div className="muted">{f.detail}</div>
                  <div className="mono muted">{f.rule_key} v{f.rule_version}</div>
                  {f.evidence && <div className="muted">{formatEvidence(f.evidence)}</div>}
                </td>
                <td>{f.guest_id ? <Link to={`/guest?agent_id=${encodeURIComponent(f.agent_id)}&guest_id=${encodeURIComponent(f.guest_id)}`}>{f.guest_name}</Link> : "宿主机"}</td>
                <td>{reviewZh[f.review_status] || f.review_status || "待复核"}<div className="muted">{f.review_note}</div></td>
                <td>{fmtTime(f.detected_at)}</td>
                <td className="actions">
                  <button className="secondary" onClick={() => review(f.id, "confirmed")}>确认</button>
                  <button className="secondary" onClick={() => review(f.id, "false_positive")}>误报</button>
                  <button className="secondary" onClick={() => review(f.id, "accepted")}>知悉</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length === 0 && <div className="empty">没有匹配的发现</div>}
      </div>
    </div>
  );
}
