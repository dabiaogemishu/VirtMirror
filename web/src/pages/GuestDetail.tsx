import { Samples } from "./Operations";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { fmtBytes, fmtTime, kindZh, reviewZh, sevZh, statusZh } from "../lib/labels";

const flagZh: Record<string, string> = {
  tmp_exe: "临时目录执行",
  deleted_exe: "可执行文件已删除",
  stratum_cmdline: "命令行含矿池地址",
};

export default function GuestDetail() {
  const [sp] = useSearchParams();
  const agentId = sp.get("agent_id") || "";
  const guestId = sp.get("guest_id") || "";
  const [data, setData] = useState<any>(null);
  const [tab, setTab] = useState("traffic");
  const [msg, setMsg] = useState("");
  useEffect(() => {
    if (!agentId || !guestId) return;
    api(`/api/guests/${encodeURIComponent(agentId)}/${encodeURIComponent(guestId)}`).then(setData).catch(e => setMsg(e.message));
  }, [agentId, guestId]);
  async function aiReview() {
    setMsg("正在请求 AI 深度审查…");
    try {
      const res = await api<any>("/api/ai/review", {
        method: "POST",
        body: JSON.stringify({ scope: "guest", agent_id: agentId, guest_id: guestId }),
      });
      setMsg(res.status === "ok" ? `AI 结论（仅建议）：${res.summary}` : `AI 失败：${res.error}`);
    } catch (e: any) { setMsg(e.message); }
  }
  if (!data) return <p className="muted">{msg || "加载中…"}</p>;
  const rec = data.record || {};
  const t = data.traffic || {};
  const collected = t.traffic_capability === "collected";
  return (
    <div>
      <div className="page-head">
        <div>
          <div className="muted"><Link to="/guests">实例</Link> / {data.name}</div>
          <h2>{data.name}</h2>
          <p className="muted">{kindZh[data.kind] || data.kind} · {statusZh[data.status] || data.status} · 最近上报 {fmtTime(data.last_seen_at)}</p>
        </div>
        <button onClick={aiReview}>AI 审查此实例</button>
      </div>
      {msg && <div className="panel">{msg}</div>}
      <div className="cards">
        <div className="card"><div className="label">连接</div><div className="value">{collected ? (t.connection_total ?? "—") : "未采集"}</div></div>
        <div className="card"><div className="label">来源 IP</div><div className="value">{collected ? (t.source_ips || []).length : "未采集"}</div></div>
        <div className="card"><div className="label">去向 IP</div><div className="value">{collected ? (t.dest_ips || []).length : "未采集"}</div></div>
        <div className="card"><div className="label">累计入/出</div><div className="value" style={{ fontSize: "1.05rem" }}>{fmtBytes(t.rx_bytes ?? rec.rx_bytes)} / {fmtBytes(t.tx_bytes ?? rec.tx_bytes)}</div></div>
      </div>
      <Samples agent={agentId} guest={guestId}/>
      {t.truncated && <div className="limit">连接表或实例明细达到采样上限，未列出的连接仍可能存在。</div>}
      {t.traffic_note && <div className="limit">{t.traffic_note}</div>}
      {t.process_note && <div className="limit">{t.process_note}</div>}
      <div className="tabs">
        {[["traffic", "流量与 IP"], ["flows", "连接明细"], ["proc", "进程线索"], ["cfg", "配置"], ["findings", "规则发现"]].map(([k, l]) => (
          <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>{l}</button>
        ))}
      </div>
      {tab === "traffic" && (
        <div className="split">
          <IpTable title="来源 IP（入站对端）" rows={t.source_ips || []} history={(data.ip_history || []).filter((x: any) => x.direction === "source")} />
          <IpTable title="去向 IP（出站对端）" rows={t.dest_ips || []} history={(data.ip_history || []).filter((x: any) => x.direction === "dest")} />
        </div>
      )}
      {tab === "flows" && (
        <div className="panel">
          <p className="muted">方向、协议、端口、状态与次数来自 conntrack 快照。字节仅在内核开启 accounting 时出现。</p>
          <table>
            <thead><tr><th>方向</th><th>协议</th><th>本地</th><th>远端</th><th>状态</th><th>次数</th><th>字节</th></tr></thead>
            <tbody>
              {(t.flows || []).map((f: any, i: number) => (
                <tr key={i}>
                  <td>{f.direction === "inbound" ? "入站" : f.direction === "outbound" ? "出站" : f.direction}</td>
                  <td>{f.protocol}</td>
                  <td className="mono">{f.local_ip}:{f.local_port}</td>
                  <td className="mono">{f.remote_ip}:{f.remote_port}{f.translated && <div className="muted">映射 {f.translated[0]} / {f.translated[1]}</div>}</td>
                  <td>{f.state}</td>
                  <td>{f.count}</td>
                  <td>{f.bytes ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {(t.flows || []).length === 0 && <div className="empty">没有可展示的连接明细</div>}
        </div>
      )}
      {tab === "proc" && (
        <div className="panel">
          <table>
            <thead><tr><th>PID</th><th>名称</th><th>路径</th><th>标记</th></tr></thead>
            <tbody>
              {(t.processes || []).map((p: any) => (
                <tr key={p.pid}><td>{p.pid}</td><td>{p.name}</td><td className="mono">{p.exe || "—"}</td><td>{(p.flags || []).map((f: string) => flagZh[f] || f).join("，") || "—"}</td></tr>
              ))}
            </tbody>
          </table>
          {(t.processes || []).length === 0 && <div className="empty">本次没有命中关注名单的进程，或该类型实例无法从宿主机观察客户机进程。</div>}
        </div>
      )}
      {tab === "cfg" && (
        <div className="panel">
          <p>网卡：{(rec.nics || []).map((n: any) => `${n.name} ${(n.ipv4 || []).join(",")} ${n.mac || ""}`).join("；") || "—"}</p>
          <p>挂载：{(rec.mounts || []).map((m: any) => `${m.source} → ${m.path}`).join("；") || "无"}</p>
          <p>转发：{(rec.proxies || []).map((p: any) => `${p.listen} → ${p.connect || "—"}`).join("；") || "无"}</p>
          <p>安全项：{Object.keys(rec.security || {}).length ? Object.entries(rec.security).map(([k, v]) => `${k}=${v}`).join("；") : "无"}</p>
        </div>
      )}
      {tab === "findings" && (
        <div className="panel">
          <table>
            <thead><tr><th>严重度</th><th>标题</th><th>复核</th></tr></thead>
            <tbody>
              {(data.findings || []).map((f: any) => (
                <tr key={f.id}>
                  <td><span className={`badge ${f.severity}`}>{sevZh[f.severity] || f.severity}</span></td>
                  <td>{f.title}<div className="muted">{f.detail}</div></td>
                  <td>{reviewZh[f.review_status] || f.review_status || "待复核"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function IpTable({ title, rows, history }: { title: string; rows: any[]; history: any[] }) {
  return (
    <div className="panel">
      <strong>{title}</strong>
      <table>
        <thead><tr><th>IP</th><th>范围</th><th>本次次数</th></tr></thead>
        <tbody>
          {rows.map((r: any) => (
            <tr key={r.ip}><td className="mono ip">{r.ip}<div className="muted">{r.network_label}</div></td><td>{r.scope === "public" ? "公网" : r.scope === "private" ? "内网" : r.scope}</td><td>{r.count}</td></tr>
          ))}
        </tbody>
      </table>
      {rows.length === 0 && <div className="empty">本次快照无记录</div>}
      {history.length > 0 && (
        <>
          <p className="muted">近 7 日有界历史（最多 80 个地址）</p>
          <table>
            <thead><tr><th>IP</th><th>累计</th><th>首次</th><th>最近</th></tr></thead>
            <tbody>
              {history.slice(0, 20).map((h: any) => (
                <tr key={h.ip}><td className="mono ip">{h.ip}<div className="muted">{h.network_label}</div></td><td>{h.hit_count}</td><td>{fmtTime(h.first_seen)}</td><td>{fmtTime(h.last_seen)}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}
