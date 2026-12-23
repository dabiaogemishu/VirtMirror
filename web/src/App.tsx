import { Navigate, Route, Routes, NavLink, useNavigate } from "react-router-dom";
import { getToken, setToken } from "./api/client";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Agents from "./pages/Agents";
import Guests from "./pages/Guests";
import Findings from "./pages/Findings";
import Changes from "./pages/Changes";
import Enroll from "./pages/Enroll";
import AiSettings from "./pages/AiSettings";
import AiReviews from "./pages/AiReviews";

function Shell({ children }: { children: React.ReactNode }) {
  const nav = useNavigate();
  const logout = () => {
    setToken(null);
    nav("/login");
  };
  return (
    <div className="layout">
      <aside className="sidebar">
        <h1>VirtMirror</h1>
        <div className="sub">照妖镜 · 虚拟化审查台</div>
        <nav className="nav">
          <NavLink to="/" end>总览</NavLink>
          <NavLink to="/agents">宿主机 / Agent</NavLink>
          <NavLink to="/guests">实例</NavLink>
          <NavLink to="/findings">规则发现</NavLink>
          <NavLink to="/changes">变更追踪</NavLink>
          <NavLink to="/enroll">接入安装</NavLink>
          <NavLink to="/ai">LLM 设置</NavLink>
          <NavLink to="/ai-reviews">AI 深度审查</NavLink>
        </nav>
        <div style={{ marginTop: "2rem" }}>
          <button className="secondary" onClick={logout}>退出登录</button>
        </div>
      </aside>
      <main className="main">{children}</main>
    </div>
  );
}

function Private({ children }: { children: React.ReactNode }) {
  if (!getToken()) return <Navigate to="/login" replace />;
  return <Shell>{children}</Shell>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/" element={<Private><Dashboard /></Private>} />
      <Route path="/agents" element={<Private><Agents /></Private>} />
      <Route path="/guests" element={<Private><Guests /></Private>} />
      <Route path="/findings" element={<Private><Findings /></Private>} />
      <Route path="/changes" element={<Private><Changes /></Private>} />
      <Route path="/enroll" element={<Private><Enroll /></Private>} />
      <Route path="/ai" element={<Private><AiSettings /></Private>} />
      <Route path="/ai-reviews" element={<Private><AiReviews /></Private>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
