import { useEffect, useState } from "react";
import { api, displayMetric } from "../api/client";

const kindZh: Record<string, string> = {
  incus_lxc: "Incus LXC",
  incus_vm_nat: "Incus KVM (NAT)",
  incus_vm_other: "Incus KVM",
  qemu_libvirt: "QEMU/libvirt",
  qemu_standalone: "QEMU 独立",
  unknown: "未知",
};

export default function Guests() {
  const [rows, setRows] = useState<any[]>([]);
  const [msg, setMsg] = useState("");
  useEffect(() => { api<any[]>("/api/guests").then(setRows).catch(console.error); }, []);
  async function aiReview(g: any) {
    setMsg("正在请求 AI 深度审查…");
    try {
      const res = await api<any>("/api/ai/review", {
        method: "POST",
        body: JSON.stringify({ scope: "guest", agent_id: g.agent_id, guest_id: g.guest_id }),
      });
      setMsg(res.status === "ok" ? `AI 结论（仅建议）：${res.summary}` : `AI 失败：${res.error}`);
    } catch (e: any) {
      setMsg(e.message);
    }
  }
  return (
    <div>
      <h2>实例清单</h2>
      {msg && <div className="panel">{msg}</div>}
      <div className="panel">
        <table>
          <thead><tr><th>名称</th><th>类型</th><th>状态</th><th>采集</th><th>CPU</th><th>内存</th><th>项目</th><th></th></tr></thead>
          <tbody>
            {rows.map(g => {
              const rec = g.record || {};
              const cap = g.capability || rec.capability;
              return (
                <tr key={g.agent_id + g.guest_id}>
                  <td>{g.name}</td>
                  <td>{kindZh[g.kind] || g.kind}</td>
                  <td>{g.status}</td>
                  <td><span className={`badge ${cap === "collection_failed" ? "failed" : ""}`}>
                    {cap === "collected" ? "已采集" : cap === "not_collected" ? "未采集" : "采集失败"}
                  </span></td>
                  <td>{displayMetric(cap, rec.spec?.cpu)}</td>
                  <td>{displayMetric(cap, rec.spec?.memory_bytes ? Math.round(rec.spec.memory_bytes / 1048576) + " MiB" : null)}</td>
                  <td>{g.project || "—"}</td>
                  <td><button className="secondary" onClick={() => aiReview(g)}>AI 审查</button></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
