import { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import { catZh, sevZh } from "../lib/labels";

export default function Rules() {
  const [rows, setRows] = useState<any[]>([]);
  const [cat, setCat] = useState("");
  useEffect(() => { api<any[]>("/api/rules").then(setRows).catch(console.error); }, []);
  const filtered = useMemo(() => rows.filter(r => !cat || r.category === cat), [rows, cat]);
  const groups = useMemo(() => {
    const m = new Map<string, any[]>();
    for (const r of filtered) {
      const k = r.category_zh || catZh[r.category] || r.category;
      m.set(k, [...(m.get(k) || []), r]);
    }
    return [...m.entries()];
  }, [filtered]);
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>基础审查规则</h2>
          <p className="muted">确定性规则，含中文说明、严重度与误报提示。名称或端口命中不等于最终定性。</p>
        </div>
      </div>
      <div className="toolbar">
        <select value={cat} onChange={e => setCat(e.target.value)}>
          <option value="">全部类别</option>
          {Object.entries(catZh).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <span className="muted">共 {filtered.length} 条</span>
      </div>
      {groups.map(([name, items]) => (
        <div className="panel table-wrap" key={name}>
          <strong>{name}</strong>
          <table>
            <thead><tr><th>规则</th><th>严重度</th><th>说明</th><th>误报注意</th></tr></thead>
            <tbody>
              {items.map(r => (
                <tr key={r.rule_key}>
                  <td>{r.title}<div className="mono muted">{r.rule_key}</div></td>
                  <td><span className={`badge ${r.severity}`}>{sevZh[r.severity] || r.severity}</span></td>
                  <td>{r.explanation}</td>
                  <td className="muted">{r.false_positive_note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </div>
  );
}
