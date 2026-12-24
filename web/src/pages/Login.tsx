import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, setToken } from "../api/client";

export default function Login() {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");
  const nav = useNavigate();
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      const res = await api<{ token: string }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setToken(res.token);
      nav("/");
    } catch (e: any) {
      setErr(e.message || String(e));
    }
  }
  return (
    <div className="login-wrap">
      <div className="panel login-box">
        <h2>VirtMirror 照妖镜</h2>
        <p className="muted">管理员登录 · 审查台 1.0.2</p>
        <form onSubmit={submit}>
          <div className="form-row"><label>用户名</label><input value={username} onChange={e => setUsername(e.target.value)} /></div>
          <div className="form-row"><label>密码</label><input type="password" value={password} onChange={e => setPassword(e.target.value)} /></div>
          {err && <div className="err">{err}</div>}
          <button type="submit">登录</button>
        </form>
      </div>
    </div>
  );
}
