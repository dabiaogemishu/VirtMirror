export const kindZh: Record<string, string> = {
  incus_lxc: "Incus LXC",
  incus_vm_nat: "Incus KVM (NAT)",
  incus_vm_other: "Incus KVM",
  qemu_libvirt: "QEMU/libvirt",
  qemu_standalone: "QEMU 独立",
  unknown: "未知",
};

export const statusZh: Record<string, string> = {
  running: "运行中",
  stopped: "已停止",
  frozen: "已冻结",
  error: "错误",
  unknown: "未知",
};

export const sevZh: Record<string, string> = {
  info: "信息",
  low: "低",
  medium: "中",
  high: "高",
  critical: "严重",
};

export const catZh: Record<string, string> = {
  isolation: "隔离与权限",
  exposure: "暴露与转发",
  proxy: "代理与隧道",
  spam: "邮件与垃圾",
  scan: "扫描与探测",
  mining: "挖矿",
  c2: "远控与恶意端口",
  malware: "恶意程序",
  traffic: "连接与流量",
  collect: "采集缺口",
};

export const reviewZh: Record<string, string> = {
  pending: "待复核",
  confirmed: "已确认",
  false_positive: "误报",
  accepted: "已知悉",
};

export function fmtBytes(n?: number | null): string {
  if (n === null || n === undefined) return "未采集";
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MiB`;
  return `${(n / 1073741824).toFixed(2)} GiB`;
}

export function fmtTime(s?: string | null): string {
  if (!s) return "—";
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return s;
  return d.toLocaleString("zh-CN", { hour12: false });
}
