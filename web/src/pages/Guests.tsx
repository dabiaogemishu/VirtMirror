import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, displayMetric } from "../api/client";
import { fmtBytes, kindZh, statusZh } from "../lib/labels";

export default function Guests() {
  const [rows, setRows] = useState<any[]>([]);
  const [q, setQ] = useState("");
  const [kind, setKind] = useState("");
  const nav = useNavigate();
  const [page,setPage]=useState(0);
  const [msg,setMsg]=useState("");
  useEffect(()=>{
    const c=new AbortController();
    setMsg("查询中…");setRows([]);
    const timer=window.setTimeout(()=>{
      const params=new URLSearchParams({q:q.trim(),kind,limit:"51",offset:String(page*50)});
      api<any[]>("/api/guests?"+params,{signal:c.signal}).then(v=>{
        if(!c.signal.aborted){setRows(v);setMsg("");}
      }).catch(e=>{if(!c.signal.aborted)setMsg(e.message);});
    },250);
    return ()=>{c.abort();clearTimeout(timer);};
  },[q,kind,page]);
  const filtered=rows.slice(0,50);
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>实例清单</h2>
          <p className="muted">点击实例查看来源 IP、去向 IP、连接与规则证据。缺失观测会标明原因。</p>
        </div>
      </div>
      <div className="toolbar">
        <input placeholder="搜索名称 / 项目" value={q} onChange={e => {setQ(e.target.value);setPage(0);}} />
        <select value={kind} onChange={e => {setKind(e.target.value);setPage(0);}}>
          <option value="">全部类型</option>
          {Object.entries(kindZh).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </div>
      <div className="panel table-wrap">
        <table>
          <thead><tr><th>名称</th><th>类型</th><th>状态</th><th>采集</th><th>流量入/出</th><th>CPU</th><th>内存</th><th>项目</th></tr></thead>
          <tbody>
            {filtered.map(g => {
              const rec = g.record || {};
              const cap = g.capability || rec.capability;
              return (
                <tr key={g.agent_id + g.guest_id} className="clickable" onClick={() => nav(`/guest?agent_id=${encodeURIComponent(g.agent_id)}&guest_id=${encodeURIComponent(g.guest_id)}`)}>
                  <td><Link to={`/guest?agent_id=${encodeURIComponent(g.agent_id)}&guest_id=${encodeURIComponent(g.guest_id)}`}>{g.name}</Link><div className="muted">{g.hostname} · {g.agent_id.slice(-8)}</div></td>
                  <td>{kindZh[g.kind] || g.kind}</td>
                  <td>{statusZh[g.status] || g.status}</td>
                  <td><span className={`badge ${cap === "collection_failed" ? "failed" : ""}`}>
                    {cap === "collected" ? "已采集" : cap === "not_collected" ? "未采集" : "采集失败"}
                  </span></td>
                  <td>{fmtBytes(rec.rx_bytes)} / {fmtBytes(rec.tx_bytes)}</td>
                  <td>{displayMetric(cap, rec.spec?.cpu)}</td>
                  <td>{displayMetric(cap, rec.spec?.memory_bytes ? Math.round(rec.spec.memory_bytes / 1048576) + " MiB" : null)}</td>
                  <td>{g.project || "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {filtered.length === 0 && <div className="empty">{msg||"没有匹配的实例"}</div>}
      </div>
      <div className="toolbar"><button disabled={!page} onClick={()=>setPage(page-1)}>上一页</button>第 {page+1} 页
        <button disabled={rows.length<=50} onClick={()=>setPage(page+1)}>下一页</button></div>
    </div>
  );
}
