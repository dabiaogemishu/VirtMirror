import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { fmtBytes } from "../lib/labels";

export const change = (body: object) => api("/api/operations", { method:"POST", body:JSON.stringify(body) });
const date = (t:number) => new Date(t*1000).toLocaleString();
const fields = {collect:"采集周期（秒）",heartbeat:"心跳周期（秒）",connections:"连接数",cpu:"CPU（单核 100%）",pps:"上行 PPS",mbps:"上行 Mbps"};

export default function Operations() {
  const [agents,setAgents]=useState<any[]>([]);
  const [agent,setAgent]=useState("");
  const [info,setInfo]=useState<any>();
  const [policy,setPolicy]=useState<any>();
  const [msg,setMsg]=useState("");
  const [rev,setRev]=useState(0);
  const [hits,setHits]=useState<any[]>();
  const [mail,setMail]=useState("");
  const [query,setQuery]=useState<Record<string,string>>({});
  useEffect(()=>{api<any[]>("/api/agents").then(setAgents).catch(e=>setMsg(e.message));},[]);
  useEffect(()=>{
    const c=new AbortController();
    setInfo(null);setPolicy(null);setHits(undefined);
    api<any>("/api/operations?agent="+encodeURIComponent(agent),{signal:c.signal})
      .then(v=>{if(!c.signal.aborted){setInfo(v);setPolicy(v.policy);}})
      .catch(e=>{if(!c.signal.aborted)setMsg(e.message);});
    return ()=>c.abort();
  },[agent,rev]);
  async function update(body:object) {
    try {await change(body);setMsg("已记录，采集策略和静默在后续上报时生效。");setRev(x=>x+1);}
    catch(e:any){setMsg(e.message);}
  }
  async function lookup() {
    setHits(undefined);setMsg("");
    const p=new URLSearchParams({agent});
    for(const [k,v] of Object.entries(query)) if(v.trim()) p.set(k,k==="at"?String(Math.floor(Date.parse(v)/1000)):v.trim());
    try {setHits((await api<any>("/api/operations?"+p)).nat);}
    catch(e:any){setMsg(e.message);}
  }
  return <div className="ops">
    <h2>审查策略与投诉反查</h2>
    <div className="toolbar"><select value={agent} onChange={e=>{setAgent(e.target.value);setMsg("");}}>
      <option value="">全部宿主机 · 选择节点编辑策略</option>
      {agents.map(a=><option key={a.id} value={a.id}>{a.group || "未分组"} / {a.hostname} · {a.id.slice(-8)}</option>)}
    </select></div>
    {msg && <div className="panel" role="status">{msg}</div>}
    {info && <div className="panel">主库分配 {fmtBytes(info.database_bytes)} · 告警{info.notifications?"已配置":"未配置"} · 队列 {info.queued} 条</div>}
    {agent && policy && <form className="panel" onSubmit={e=>{e.preventDefault();update({op:"policy",agent,policy});}}>
      <h3>节点策略</h3>
      <p className="muted">周期填 0 继承主控配置，其他值为 30–3600 秒。行为阈值只作用于最近三个 5 分钟时段，至少两个时段末次样本达标才提示。</p>
      <div className="ops-grid"><label>分组标签<input value={policy.group} onChange={e=>setPolicy({...policy,group:e.target.value})}/></label>
        {Object.entries(fields).map(([k,v])=><label key={k}>{v}<input required type="number" min={k==="collect"||k==="heartbeat"?0:1} value={policy[k]}
          onChange={e=>setPolicy({...policy,[k]:Number(e.target.value)})}/></label>)}
      </div>
      <label>静默规则 ID（英文逗号分隔，保留信息级记录）<input value={policy.disabled.join(",")} onChange={e=>setPolicy({...policy,disabled:e.target.value.split(",").map(v=>v.trim())})}/></label>
      <p><label><input type="checkbox" style={{width:"auto"}} checked={policy.nat} onChange={e=>setPolicy({...policy,nat:e.target.checked})}/> 保存 NAT 地址与端口样本，最多查询近 24 小时</label></p>
      <div className="toolbar"><button>保存策略</button><button type="button" className="secondary" disabled={info?.pending}
        onClick={()=>update({op:"refresh",agent})}>{info?.pending?"等待完整快照":"请求完整快照"}</button></div>
    </form>}
    <div className="panel">
      <h3>NAT 投诉反查</h3>
      <p className="muted">仅查询已开启记录的节点。时间使用浏览器本地时区，前后各 5 分钟。最多返回 100 条样本，未命中无法排除短连接。</p>
      <details><summary>从投诉文本提取候选 IPv4 地址（仅浏览器本地）</summary>
        <textarea value={mail} onChange={e=>setMail(e.target.value)} maxLength={32000} placeholder="粘贴已脱敏的投诉片段"/>
        <div className="toolbar">{Array.from(new Set(mail.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)||[])).slice(0,12).map(ip=>
          <button className="secondary" key={ip} onClick={()=>setQuery({...query,[query.ip?"remote":"ip"]:ip})}>{ip}</button>)}</div>
      </details>
      <form onSubmit={e=>{e.preventDefault();lookup();}}><div className="ops-grid">
        {Object.entries({ip:"映射 IP（必填）",port:"映射端口",remote:"远端 IP",peer_port:"远端端口",at:"发生时间"}).map(([k,v])=>
          <label key={k}>{v}<input required={k==="ip"} type={k==="at"?"datetime-local":k.includes("port")?"number":"text"}
            value={query[k]||""} onChange={e=>setQuery({...query,[k]:e.target.value})}/></label>)}
        <label>协议<select onChange={e=>setQuery({...query,proto:e.target.value})}><option value="">全部</option><option>TCP</option><option>UDP</option></select></label>
      </div><button disabled={!query.ip?.trim()}>反查样本</button></form>
      {hits && <div className="table-wrap"><table><thead><tr><th>采样时间</th><th>实例</th><th>方向</th><th>映射端点</th><th>实例端点</th><th>远端</th></tr></thead>
        <tbody>{hits.map((r,i)=><tr key={i}><td>{date(r.ts)}</td><td><Link to={"/guest?"+new URLSearchParams({agent_id:r.agent,guest_id:r.guest})}>{r.guest}</Link><div>{r.agent.slice(-8)}</div></td>
          <td>{r.direction==="outbound"?"出站":"入站"} · {r.protocol}</td><td>{r.public} / {r.port}</td><td>{r.local} / {r.local_port}</td><td>{r.remote} / {r.remote_port}</td></tr>)}</tbody></table>
          {!hits.length && <p>没有匹配的保留样本。</p>}</div>}
    </div>
    <div className="panel table-wrap"><h3>限时静默</h3>
      {info?.allows.map((r:any,i:number)=><p key={i}>{r.agent} · {r.guest} · {r.rule} · {r.reason} · 到期 {date(r.until)} <button className="secondary" onClick={()=>update({op:"allow",agent:r.agent,guest:r.guest,rule:r.rule,minutes:0,reason:"人工撤销"})}>撤销</button></p>)}
      {!info?.allows.length && <span className="muted">暂无生效中的静默</span>}
    </div>
    <div className="panel table-wrap"><h3>最近管理记录</h3><table><thead><tr><th>时间</th><th>操作人</th><th>操作</th><th>对象</th><th>说明</th></tr></thead>
      <tbody>{info?.logs.map((r:any,i:number)=><tr key={i}><td>{date(r.ts)}</td><td>{r.actor}</td><td>{r.action}</td><td>{r.target}</td><td>{r.detail}</td></tr>)}</tbody></table></div>
  </div>;
}

export function Samples({agent,guest}:{agent:string;guest:string}) {
  const [rows,setRows]=useState<any[]>([]);
  const [evidence,setEvidence]=useState<any>();
  const [note,setNote]=useState("");
  useEffect(()=>{
    const c=new AbortController();
    api<any>("/api/operations?"+new URLSearchParams({agent,guest}),{signal:c.signal})
      .then(r=>{setRows(r.samples);setEvidence(r.evidence?.[0]);}).catch(()=>setRows([]));
    return ()=>c.abort();
  },[agent,guest]);
  return <div className="panel table-wrap"><h3>近一小时资源观测</h3>
    <button className="secondary" onClick={()=>change({op:"refresh",agent,guest}).then(()=>setNote("已请求。等待后续上报并刷新页面，单节点仅保留最后一个专项请求。")).catch(e=>setNote(e.message))}>专项采集</button>
    <p>{note}</p>{evidence && <p>{date(evidence.ts)} · {evidence.note}</p>}
    <p className="muted">每 5 分钟保留末次上报样本。CPU 单核满载为 100%，速率按两次计数差估算，缺失显示为横线。</p>
    <table><thead><tr><th>时间</th><th>CPU %</th><th>内存</th><th>下行 Mbps</th><th>上行 Mbps</th><th>上行 PPS</th><th>连接</th></tr></thead>
    <tbody>{rows.map(r=><tr key={r.ts}><td>{date(r.ts)}</td><td>{r.cpu??"—"}</td><td>{fmtBytes(r.memory)}</td><td>{r.rx??"—"}</td><td>{r.tx??"—"}</td><td>{r.pps??"—"}</td><td>{r.connections??"—"}</td></tr>)}</tbody></table></div>;
}
