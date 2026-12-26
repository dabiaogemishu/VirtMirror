import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { fmtBytes, fmtTime, kindZh } from "../lib/labels";

const pageSize = 50;

export default function Traffic() {
  const [rows, setRows] = useState<any[]>([]);
  const [q, setQ] = useState("");
  const [address, setAddress] = useState("");
  const [ip, setIp] = useState("");
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError("");
    setRows([]);
    const timer = window.setTimeout(async () => {
      const params = new URLSearchParams({
        q: q.trim(), offset: String(page * pageSize), limit: String(pageSize + 1),
      });
      if (ip) params.set("ip", ip);
      try {
        const results = await api<any[]>("/api/traffic?" + params, { signal: controller.signal });
        if (!controller.signal.aborted) setRows(results);
      } catch (err) {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : "加载失败");
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }, 250);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [q, page, ip]);

  return (
    <div>
      <div className="page-head">
        <div>
          <h2>{ip ? "历史 IP 反查" : "流量去向"}</h2>
          <p className="muted">{ip
            ? "查询 " + ip + " 的历史观测。每个方向最多保留 80 个地址，超过 7 天未出现的记录定期清理。首次与末次之间可能有间断，结果仅供定位候选实例。"
            : "查看最近上报的连接快照。IP 数量为样本内的去重值，点击实例查看详细证据。"}</p>
        </div>
      </div>
      <form className="toolbar" onSubmit={e => { e.preventDefault(); setIp(address.trim()); setPage(0); }}>
        <input aria-label="筛选宿主机或实例" placeholder="筛选宿主机或实例" value={q}
          onChange={e => { setQ(e.target.value); setPage(0); }} />
        <input aria-label="历史远端 IP" placeholder="完整 IPv4 或 IPv6 地址" value={address}
          onChange={e => setAddress(e.target.value)} />
        <button disabled={!address.trim()}>反查远端 IP</button>
        <button type="button" onClick={() => { setPage(0); setIp(""); setAddress(""); setQ(""); }}>重置</button>
      </form>
      <div className="panel table-wrap">
        <table>
          <thead><tr>
            {(ip ? ["实例", "地址角色", "首次观测", "末次观测", "累计样本计数", "资产状态"]
              : ["实例", "连接", "来源 IP", "去向 IP", "累计入/出", "观测范围", "采集时间"]).map(h => <th key={h}>{h}</th>)}
          </tr></thead>
          <tbody>
            {rows.slice(0, pageSize).map(r => {
              const t = r.traffic || {};
              const ok = t.traffic_capability === "collected";
              return (
                <tr key={JSON.stringify([r.agent_id, r.guest_id, r.direction])}>
                  <td>
                    <Link to={`/guest?agent_id=${encodeURIComponent(r.agent_id)}&guest_id=${encodeURIComponent(r.guest_id)}`}>{r.name || r.guest_id}</Link>
                    <div className="muted">{r.hostname} · {kindZh[r.kind] || r.kind}</div>
                    <div className="muted mono">{r.guest_id} · {r.agent_id.slice(-8)}</div>
                  </td>
                  {ip ? <>
                    <td>{r.direction === "source" ? "入站来源" : "出站目标"}</td>
                    <td>{fmtTime(r.first_seen)}</td><td>{fmtTime(r.updated_at)}</td>
                    <td>{r.hits}</td><td>{r.archived ? "历史资产" : "在册"}</td>
                  </> : <>
                    <td>{ok ? t.connection_total : "未采集"}</td>
                    <td>{ok ? t.source_ips_count : "—"}<div className="mono ip muted">{ok && t.source_ips_top}</div></td>
                    <td>{ok ? t.dest_ips_count : "—"}<div className="mono ip muted">{ok && t.dest_ips_top}</div></td>
                    <td>{fmtBytes(t.rx_bytes)} / {fmtBytes(t.tx_bytes)}</td>
                    <td>
                      <span className={ok && !t.truncated ? "badge ok" : "badge"}>{!ok ? "未采集" : t.truncated ? "样本已截断" : "已采集"}</span>
                      <div className="muted">{t.traffic_note}</div>
                      {t.process_capability === "partial" && <div className="muted">{t.process_note}</div>}
                    </td>
                    <td>{fmtTime(r.updated_at)}</td>
                  </>}
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 && <div className="empty" role="status">{loading ? "查询中…" : error || (ip ? "未找到保留记录，无法排除未采样的连接。" : "没有匹配的流量快照")}</div>}
      </div>
      <div className="toolbar">
        <button disabled={!page || loading} onClick={() => setPage(page - 1)}>上一页</button>
        <span>第 {page + 1} 页</span>
        <button disabled={rows.length <= pageSize || loading} onClick={() => setPage(page + 1)}>下一页</button>
      </div>
    </div>
  );
}
