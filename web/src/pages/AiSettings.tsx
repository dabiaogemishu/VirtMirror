import { useEffect, useState } from "react";
import { api } from "../api/client";

export default function AiSettings() {
  const [profiles, setProfiles] = useState<any[]>([]);
  const [status, setStatus] = useState<any>(null);
  const [form, setForm] = useState({ name: "默认模型", base_url: "http://127.0.0.1:18080/v1", model: "mock-model", api_key: "", set_default: true });
  const [msg, setMsg] = useState("");
  const load = async () => {
    setProfiles(await api("/api/ai/profiles"));
    setStatus(await api("/api/ai/status"));
  };
  useEffect(() => { load().catch(console.error); }, []);
  async function save() {
    setMsg("");
    try {
      await api("/api/ai/profiles", { method: "POST", body: JSON.stringify({ ...form, provider: "openai-compatible", timeout_secs: 60 }) });
      setForm({ ...form, api_key: "" });
      setMsg("已保存（API Key 加密存储，不会回显明文）");
      load();
    } catch (e: any) { setMsg(e.message); }
  }
  async function test(id?: number) {
    setMsg("测试连接中…");
    try {
      const body = id ? { profile_id: id } : { base_url: form.base_url, model: form.model, api_key: form.api_key || "test-key" };
      const res = await api<any>("/api/ai/test", { method: "POST", body: JSON.stringify(body) });
      setMsg(res.ok ? "连接成功" : JSON.stringify(res));
    } catch (e: any) { setMsg("连接失败：" + e.message); }
  }
  return (
    <div>
      <div className="page-head"><div><h2>LLM 模型设置</h2><p className="muted">OpenAI 兼容接口。深度审查仅人工触发，结论仅供参考。</p></div></div>
      <div className="panel">
        <p>{status?.enabled ? <span className="ok">已配置</span> : <span className="muted">未启用</span>} — {status?.note}</p>
        <p className="muted">支持 OpenAI 兼容接口。API Key 加密保存；列表仅显示是否已配置与脱敏后缀。</p>
      </div>
      <div className="split">
        <div className="panel">
          <h3>导入 / 新建</h3>
          <div className="form-row"><label>名称</label><input value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} /></div>
          <div className="form-row"><label>Base URL</label><input value={form.base_url} onChange={e => setForm({ ...form, base_url: e.target.value })} /></div>
          <div className="form-row"><label>模型名</label><input value={form.model} onChange={e => setForm({ ...form, model: e.target.value })} /></div>
          <div className="form-row"><label>API Key</label><input type="password" value={form.api_key} onChange={e => setForm({ ...form, api_key: e.target.value })} placeholder="不会回显已保存的密钥" /></div>
          <div className="row">
            <button onClick={save}>保存</button>
            <button className="secondary" onClick={() => test()}>测试连接</button>
          </div>
          {msg && <div style={{ marginTop: 8 }}>{msg}</div>}
        </div>
        <div className="panel">
          <h3>已保存配置</h3>
          <table>
            <thead><tr><th>名称</th><th>模型</th><th>Key</th><th>默认</th><th></th></tr></thead>
            <tbody>
              {profiles.map(p => (
                <tr key={p.id}>
                  <td>{p.name}<div className="mono muted">{p.base_url}</div></td>
                  <td>{p.model}</td>
                  <td>{p.has_api_key ? (p.api_key_masked || "已配置") : "未配置"}</td>
                  <td>{p.is_default ? "是" : ""}</td>
                  <td className="row">
                    <button className="secondary" onClick={() => test(p.id)}>测试</button>
                    <button className="secondary" onClick={async () => { await api(`/api/ai/profiles/${p.id}/default`, { method: "POST", body: "{}" }); load(); }}>设默认</button>
                    <button className="danger" onClick={async () => { await api(`/api/ai/profiles/${p.id}/delete`, { method: "POST", body: "{}" }); load(); }}>删除</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
