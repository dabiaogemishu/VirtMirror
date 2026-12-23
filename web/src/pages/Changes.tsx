import { useEffect, useState } from "react";
import { api } from "../api/client";

export default function Changes() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => { api<any[]>("/api/changes").then(setRows).catch(console.error); }, []);
  return (
    <div>
      <h2>变更追踪</h2>
      <div className="panel">
        <table>
          <thead><tr><th>类型</th><th>摘要</th><th>实例</th><th>时间</th></tr></thead>
          <tbody>
            {rows.map(c => (
              <tr key={c.id}>
                <td><span className="badge">{c.kind}</span></td>
                <td>{c.summary}</td>
                <td>{c.guest_name || "—"}</td>
                <td>{c.detected_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
