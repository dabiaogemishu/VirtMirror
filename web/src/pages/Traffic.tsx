import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { fmtBytes, fmtTime, kindZh } from "../lib/labels";

export default function Traffic() {
  const [rows, setRows] = useState<any[]>([]);
  const [q, setQ] = useState("");
  useEffect(() => { api<any[]>("/api/traffic").then(setRows).catch(console.error); }, []);
  const filtered = useMemo(() => rows.filter(r => !q || `${r.name} ${r.guest_id}`.toLowerCase().includes(q.toLowerCase())), [rows, q]);
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>流量去向</h2>
          <p className="muted">按实例展示来源 IP、去向 IP 与连接规模。无法观测时显示原因，不会把缺失当成零流量。</p>
        </div>
      </div>
      <div className="toolbar">
        <input placeholder="搜索实例" value={q} onChange={e => setQ(e.target.value)} />
      </div>
      <div className="panel table-wrap">
        <table>
          <thead><tr><th>实例</th><th>连接</th><th>来源 IP</th><th>去向 IP</th><th>累计入/出</th><th>观测</th><th>更新</th></tr></thead>
          <tbody>
            {filtered.map(r => {
              const t = r.traffic || {};
              const collected = t.traffic_capability === "collected";
              const topSrc = (t.source_ips || [])[0]?.ip;
              const topDst = (t.dest_ips || [])[0]?.ip;
              return (
                <tr key={r.agent_id + r.guest_id}>
                  <td>
                    <Link to={`/guest?agent_id=${encodeURIComponent(r.agent_id)}&guest_id=${encodeURIComponent(r.guest_id)}`}>{r.name || r.guest_id}</Link>
                    <div className="muted">{kindZh[r.kind] || r.kind}</div>
                  </td>
                  <td>{collected ? (t.connection_total ?? "—") : "未采集"}</td>
                  <td>{collected ? (t.source_ips || []).length : "未采集"}<div className="mono ip muted">{collected ? (topSrc || "—") : ""}</div></td>
                  <td>{collected ? (t.dest_ips || []).length : "未采集"}<div className="mono ip muted">{collected ? (topDst || "—") : ""}</div></td>
                  <td>{fmtBytes(t.rx_bytes)} / {fmtBytes(t.tx_bytes)}</td>
                  <td>
                    <span className={`badge ${t.traffic_capability === "collected" ? "ok" : ""}`}>{t.traffic_capability === "collected" ? "已采集" : "未采集"}</span>
                    {t.traffic_note && <div className="muted">{t.traffic_note}</div>}
                  </td>
                  <td className="muted">{fmtTime(r.updated_at)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {filtered.length === 0 && <div className="empty">{rows.length === 0 ? "尚无流量快照。等待 Agent 完成一次全量上报。" : "没有匹配的实例"}</div>}
      </div>
    </div>
  );
}
