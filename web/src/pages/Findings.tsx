import { useEffect, useState } from "react";
import { api } from "../api/client";

export default function Findings() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => { api<any[]>("/api/findings?open=true").then(setRows).catch(console.error); }, []);
  return (
    <div>
      <h2>规则引擎发现</h2>
      <p className="muted">以下为本地规则结论，与 AI 建议相互独立。</p>
      <div className="panel">
        <table>
          <thead><tr><th>严重度</th><th>规则</th><th>标题</th><th>实例</th><th>实际值</th><th>时间</th></tr></thead>
          <tbody>
            {rows.map(f => (
              <tr key={f.id}>
                <td><span className={`badge ${f.severity}`}>{f.severity}</span></td>
                <td className="mono">{f.rule_key} v{f.rule_version}</td>
                <td>{f.title}<div className="muted">{f.detail}</div></td>
                <td>{f.guest_name || "—"}</td>
                <td className="mono">{f.actual || "—"}</td>
                <td>{f.detected_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
