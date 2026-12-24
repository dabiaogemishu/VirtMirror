import { useState } from "react";
import { api } from "../api/client";

export default function Enroll() {
  const [label, setLabel] = useState("");
  const [result, setResult] = useState<any>(null);
  const [err, setErr] = useState("");
  async function create() {
    setErr("");
    try {
      const res = await api("/api/enroll/token", {
        method: "POST",
        body: JSON.stringify({ label: label || null }),
      });
      setResult(res);
    } catch (e: any) {
      setErr(e.message);
    }
  }
  return (
    <div>
      <div className="page-head"><div><h2>接入安装</h2><p className="muted">生成一次性命令，在宿主机执行。Agent 主动出站，无需新开入站端口。</p></div></div>
      <div className="panel">
        <div className="form-row"><label>备注（可选）</label><input value={label} onChange={e => setLabel(e.target.value)} placeholder="例如：生产 Incus 节点 A" /></div>
        <button onClick={create}>生成一次性安装命令</button>
        {err && <div className="err">{err}</div>}
        {result && (
          <div style={{ marginTop: "1rem" }}>
            <div className="muted">令牌将于 {result.expires_at} 过期（约 {Math.round(result.ttl_secs/60)} 分钟）</div>
            <pre className="mono panel" style={{ marginTop: 8 }}>{result.install_command}</pre>
          </div>
        )}
      </div>
    </div>
  );
}
