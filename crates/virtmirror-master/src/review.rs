//! Configuration, traffic, process and abuse review rules (read-only analysis).

use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};
use virtmirror_common::{
    ChangeEvent, ChangeKind, Finding, FlowObservation, GuestKind, GuestRecord, GuestTraffic,
    HostSnapshot, ProcessHint, RuleCatalogEntry, Severity,
};

pub const RULE_VERSION: u32 = 2;

const MINER_PORTS: &[u16] = &[3333, 3334, 3335, 3336, 3357, 5555, 5556, 7777, 14433, 14444];
const C2_PORTS: &[u16] = &[4444, 4443, 50050, 31337, 40056, 1337, 1234];
const PROXY_PORTS: &[u16] = &[1080, 3128, 8118, 9050, 9051, 10808, 7890, 7891];
const SMTP_PORTS: &[u16] = &[25, 465, 587];
const AMP_PORTS: &[u16] = &[53, 123, 111, 161, 389, 1900, 11211];

const MINER_NAMES: &[&str] = &[
    "xmrig",
    "minerd",
    "cpuminer",
    "xmr-stak",
    "ethminer",
    "nbminer",
    "t-rex",
    "lolminer",
    "gminer",
    "phoenixminer",
    "kdevtmpfsi",
    "kinsing",
    "kworkerds",
];
const PROXY_NAMES: &[&str] = &[
    "xray",
    "v2ray",
    "sing-box",
    "singbox",
    "mihomo",
    "clash",
    "clash-meta",
    "ss-server",
    "ssserver",
    "ss-local",
    "sslocal",
    "hysteria",
    "hysteria2",
    "trojan",
    "trojan-go",
    "tuic",
    "tuic-server",
    "naive",
    "brook",
    "gost",
    "frps",
    "frpc",
    "nps",
    "npc",
    "cloudflared",
    "ngrok",
];
const SCAN_NAMES: &[&str] = &[
    "masscan",
    "zmap",
    "nmap",
    "unicornscan",
    "hping3",
    "hydra",
    "medusa",
    "ncrack",
    "sqlmap",
    "nikto",
    "pnscan",
];
const TUNNEL_NAMES: &[&str] = &["iodine", "dns2tcp", "dnscat", "tor", "torsocks"];
const MALWARE_NAMES: &[&str] = &["billgates", "dbused", "watchdogs", "sysupdate"];

pub fn catalog() -> Vec<RuleCatalogEntry> {
    vec![
        e("window.cpu","traffic","行为窗口",Severity::Medium,"CPU 使用偏高","三个五分钟时段中至少两个达到节点 CPU 阈值。","编译、压缩等任务也会占用 CPU。"),
        e("window.pps","traffic","行为窗口",Severity::Medium,"出站包速率偏高","三个时段中至少两个达到上行 PPS 阈值。","实时业务可能产生大量小包。"),
        e("window.tx","traffic","行为窗口",Severity::Medium,"出站带宽偏高","三个时段中至少两个达到上行速率阈值。","检查备份和内容分发任务。"),
        e("window.connections","traffic","行为窗口",Severity::Medium,"连接规模偏高","三个时段中至少两个达到连接阈值。","入站繁忙不代表主动滥用。"),
        e("traffic.inbound_syn","traffic","网络行为",Severity::Medium,"入站 SYN 集中","入站 SYN 状态数量占当前连接至少一半。","实例可能正在遭受扫描，应先核对方向。"),
        e(
            "incus.privileged",
            "isolation",
            "隔离与权限",
            Severity::Critical,
            "特权容器",
            "security.privileged=true 使容器接近宿主机 root。",
            "仅当业务明确需要且已隔离时复核。",
        ),
        e(
            "incus.nesting",
            "isolation",
            "隔离与权限",
            Severity::Medium,
            "允许嵌套",
            "security.nesting=true 扩大攻击面。",
            "部分 CI 场景会开启。",
        ),
        e(
            "incus.syscall_intercept",
            "isolation",
            "隔离与权限",
            Severity::Medium,
            "危险 syscall 拦截组合",
            "部分 intercept 配置意味着工作负载需要额外内核能力。",
            "需结合发行版默认值。",
        ),
        e(
            "incus.idmap_isolated_off",
            "isolation",
            "隔离与权限",
            Severity::High,
            "未隔离 idmap",
            "security.idmap.isolated=false 降低用户命名空间隔离。",
            "旧实例可能沿用默认。",
        ),
        e(
            "host.path_mount",
            "isolation",
            "隔离与权限",
            Severity::High,
            "敏感宿主机路径挂载",
            "挂载 /、/etc、/root、docker.sock 等可导致逃逸或泄密。",
            "只读监控代理偶发挂载需人工确认。",
        ),
        e(
            "host.path_mount_rw",
            "isolation",
            "隔离与权限",
            Severity::Low,
            "可写宿主机目录挂载",
            "读写挂载扩大影响范围。",
            "备份目录常见，严重度较低。",
        ),
        e(
            "device.passthrough",
            "isolation",
            "隔离与权限",
            Severity::High,
            "设备直通",
            "GPU/PCI/USB/unix 设备直通增加逃逸面。",
            "正规 GPU 业务会命中。",
        ),
        e(
            "guest.secureboot_off",
            "isolation",
            "隔离与权限",
            Severity::Low,
            "虚拟机未启用安全启动",
            "Incus/libvirt 虚拟机未见 secureboot。",
            "许多 Linux 镜像默认关闭。",
        ),
        e(
            "network.proxy_device",
            "exposure",
            "暴露与转发",
            Severity::High,
            "端口转发 / 代理设备",
            "Incus proxy 或 QEMU hostfwd 把服务暴露到宿主机。",
            "有意发布的业务端口需对照资产清单。",
        ),
        e(
            "network.incus_vm_nat",
            "exposure",
            "暴露与转发",
            Severity::Info,
            "Incus 虚拟机使用 NAT",
            "记录网络形态，便于解释观测到的地址是内网地址。",
            "信息项。",
        ),
        e(
            "host.listen_all_interfaces",
            "exposure",
            "暴露与转发",
            Severity::Low,
            "宿主机对外监听非标准端口",
            "0.0.0.0/:: 上的非 22/80/443 监听。",
            "宿主机自身服务也会命中。",
        ),
        e(
            "host.open_amplifier",
            "exposure",
            "暴露与转发",
            Severity::Medium,
            "可能的放大/反射服务端口",
            "宿主机对外监听 DNS/NTP/SNMP/SSDP/Memcached 等常见放大端口。",
            "权威 DNS 或监控采集会命中，需确认是否对公网开放。",
        ),
        e(
            "guest.proxy_forward_public",
            "proxy",
            "代理与隧道",
            Severity::High,
            "对公网暴露的转发端口像代理入口",
            "转发监听在全网且目标端口属于常见代理端口。",
            "业务反向代理也可能使用这些端口。",
        ),
        e(
            "traffic.proxy_port",
            "proxy",
            "代理与隧道",
            Severity::Medium,
            "观察到常见代理端口连接",
            "conntrack 中出现 1080/3128/7890/9050 等端口。",
            "开发代理、软件更新通道可能使用。名称与端口都不能单独定性经营机场。",
        ),
        e(
            "process.proxy_tool",
            "proxy",
            "代理与隧道",
            Severity::Medium,
            "发现代理/穿透工具进程名",
            "进程短名命中 xray/sing-box/frp 等名单。",
            "个人自用与违规经营需人工区分；默认只提示核实授权。",
        ),
        e(
            "process.tunnel_tool",
            "proxy",
            "代理与隧道",
            Severity::Medium,
            "发现隧道或匿名网络工具",
            "iodine/dnscat/tor 等可用于隐蔽通道。",
            "隐私工具本身不等于违规。",
        ),
        e(
            "traffic.smtp_outbound",
            "spam",
            "邮件与垃圾",
            Severity::Medium,
            "实例主动连接外部 SMTP",
            "客机向公网 25/465/587 发起连接，符合直投或投稿特征。",
            "合法邮件服务器会命中；需结合是否获准发信。",
        ),
        e(
            "traffic.smtp_fanout",
            "spam",
            "邮件与垃圾",
            Severity::High,
            "SMTP 去向分散",
            "短时观察到多个公网 SMTP 对端，更接近群发或扫描 MX。",
            "邮件队列重试也可能增加对端数量。",
        ),
        e(
            "traffic.scan_fanout",
            "scan",
            "扫描与探测",
            Severity::High,
            "去向 IP 高度分散",
            "单次快照中公网去向地址数量偏高，符合扫描或爬取。",
            "CDN、软件源、P2P 也会分散；阈值已放宽。",
        ),
        e(
            "traffic.syn_scan",
            "scan",
            "扫描与探测",
            Severity::High,
            "大量 SYN 状态连接",
            "conntrack 中 SYN_SENT/SYN_RECV 偏多，像半开扫描。",
            "突发连接建立也会短暂出现 SYN。",
        ),
        e(
            "traffic.ssh_fanout",
            "scan",
            "扫描与探测",
            Severity::Medium,
            "对外 SSH 去向分散",
            "实例向多个公网地址的 22 端口发起连接。",
            "运维跳板批量登录需授权说明。",
        ),
        e(
            "process.scan_tool",
            "scan",
            "扫描与探测",
            Severity::High,
            "发现扫描或爆破工具进程",
            "masscan/nmap/hydra 等名称。",
            "授权渗透测试需工单核对。",
        ),
        e(
            "traffic.miner_port",
            "mining",
            "挖矿",
            Severity::High,
            "连接常见矿池端口",
            "出站连接到 3333/5555/14444 等 stratum 常用端口。",
            "少数合法服务占用这些端口；单独命中需结合进程。",
        ),
        e(
            "process.miner",
            "mining",
            "挖矿",
            Severity::Critical,
            "发现挖矿程序名",
            "xmrig/kdevtmpfsi/kinsing 等。",
            "名称可被伪造或碰撞，需结合路径与连接。",
        ),
        e(
            "process.stratum_cmdline",
            "mining",
            "挖矿",
            Severity::High,
            "命令行含 stratum 矿池地址",
            "cmdline 出现 stratum+tcp/ssl。",
            "夹具或安全研究环境可能故意构造。",
        ),
        e(
            "traffic.c2_port",
            "c2",
            "远控与恶意端口",
            Severity::High,
            "连接常见远控默认端口",
            "出站 4444/50050/31337 等框架默认端口。",
            "默认端口常被修改；未命中不能排除 C2。443 上的 C2 无法仅靠端口识别。",
        ),
        e(
            "process.malware_name",
            "malware",
            "恶意程序",
            Severity::High,
            "发现已知恶意活动常用伪装名",
            "billgates/watchdogs 等 Linux 僵尸网络常用名。",
            "仍可能重名，需核对路径。",
        ),
        e(
            "process.deleted_exe",
            "malware",
            "恶意程序",
            Severity::High,
            "进程可执行文件已删除",
            "客户机进程，或宿主机临时/非常见路径上的已删除可执行文件。",
            "宿主机 /usr、/lib、/bin、/sbin 下的系统程序在软件升级后常显示 deleted，不单独作为高危恶意程序。",
        ),
        e(
            "process.tmp_exe",
            "malware",
            "恶意程序",
            Severity::Medium,
            "从临时目录执行",
            "可执行文件位于 /tmp、/var/tmp、/dev/shm。",
            "部分安装脚本会在临时目录运行。",
        ),
        e(
            "traffic.connection_pressure",
            "traffic",
            "连接与流量",
            Severity::Medium,
            "连接数偏高",
            "单实例 conntrack 条目超过阈值。",
            "反向代理、下载节点会偏高。",
        ),
        e(
            "traffic.source_dispersion",
            "traffic",
            "连接与流量",
            Severity::Low,
            "来源 IP 分散",
            "入站来源公网地址较多。",
            "正常网站也会有大量访客。",
        ),
        e(
            "traffic.unattributed",
            "collect",
            "采集缺口",
            Severity::Info,
            "流量未能归属到实例",
            "缺少地址或 conntrack，页面会标明未采集而非显示为零。",
            "信息项。",
        ),
        e(
            "collect.failed",
            "collect",
            "采集缺口",
            Severity::Medium,
            "实例采集失败",
            "清单或配置读取失败。",
            "权限或守护进程未运行。",
        ),
        e(
            "collect.traffic_unavailable",
            "collect",
            "采集缺口",
            Severity::Info,
            "宿主机无法提供 conntrack",
            "未安装或无权读取连接跟踪表。",
            "信息项，提示观测边界。",
        ),
        e(
            "network.raw_bridge",
            "exposure",
            "暴露与转发",
            Severity::Medium,
            "实例网卡直接桥接物理网络",
            "非 NAT 的 bridged/macvlan 可能获得与宿主机同级的二层暴露。",
            "部分生产网络就是桥接。",
        ),
    ]
}

fn e(
    key: &str,
    cat: &str,
    cat_zh: &str,
    sev: Severity,
    title: &str,
    expl: &str,
    fp: &str,
) -> RuleCatalogEntry {
    RuleCatalogEntry {
        rule_key: key.into(),
        category: cat.into(),
        category_zh: cat_zh.into(),
        severity: sev,
        title: title.into(),
        explanation: expl.into(),
        false_positive_note: fp.into(),
    }
}

pub fn review_snapshot(
    prev: &[GuestRecord],
    snap: &HostSnapshot,
) -> (Vec<Finding>, Vec<ChangeEvent>) {
    let mut findings = Vec::new();
    let mut changes = Vec::new();

    let prev_map: BTreeMap<String, &GuestRecord> = prev.iter().map(|g| (g.id.clone(), g)).collect();
    let cur_ids: BTreeSet<String> = snap.guests.iter().map(|g| g.id.clone()).collect();
    let traffic_map: BTreeMap<String, &GuestTraffic> = snap
        .traffic
        .guests
        .iter()
        .map(|g| (g.guest_id.clone(), g))
        .collect();

    if !snap.traffic.conntrack_available {
        findings.push(Finding {
            rule_key: "collect.traffic_unavailable".into(),
            rule_version: RULE_VERSION,
            severity: Severity::Info,
            guest_id: None,
            guest_name: None,
            title: "宿主机无法提供 conntrack".into(),
            detail: snap
                .traffic
                .limitation
                .clone()
                .unwrap_or_else(|| "conntrack 不可用，来源/去向 IP 未采集。".into()),
            expected: Some("可读取 /proc/net/nf_conntrack".into()),
            actual: Some("unavailable".into()),
            detected_at: Utc::now(),
            category: "collect".into(),
            evidence: None,
        });
    }

    for p in &snap.traffic.host_processes {
        findings.extend(review_process(None, None, p, true));
    }

    for g in &snap.guests {
        if g.capability.as_str() == "collection_failed" {
            continue;
        }
        findings.extend(review_guest(g));
        if let Some(t) = traffic_map.get(&g.id) {
            findings.extend(review_traffic(g, t));
            for p in &t.processes {
                findings.extend(review_process(Some(g), Some(t), p, false));
            }
        }

        if let Some(old) = prev_map.get(&g.id) {
            if old.raw_config_hash != g.raw_config_hash {
                changes.push(ChangeEvent {
                    kind: ChangeKind::Changed,
                    guest_id: Some(g.id.clone()),
                    guest_name: Some(g.name.clone()),
                    summary: format!("实例 {} 配置发生变化", g.name),
                    before_hash: Some(old.raw_config_hash.clone()),
                    after_hash: Some(g.raw_config_hash.clone()),
                    diff_json: Some(serde_json::json!({
                        "before_status": old.status.as_str(),
                        "after_status": g.status.as_str(),
                        "before_proxies": old.proxies.len(),
                        "after_proxies": g.proxies.len(),
                        "before_mounts": old.mounts.len(),
                        "after_mounts": g.mounts.len(),
                    })),
                    detected_at: Utc::now(),
                });
            }
            if old.status != g.status {
                changes.push(ChangeEvent {
                    kind: ChangeKind::StatusChanged,
                    guest_id: Some(g.id.clone()),
                    guest_name: Some(g.name.clone()),
                    summary: format!(
                        "实例 {} 状态 {} → {}",
                        g.name,
                        old.status.label_zh(),
                        g.status.label_zh()
                    ),
                    before_hash: Some(old.raw_config_hash.clone()),
                    after_hash: Some(g.raw_config_hash.clone()),
                    diff_json: None,
                    detected_at: Utc::now(),
                });
            }
            let old_proxy: BTreeSet<_> = old.proxies.iter().map(|p| p.listen.clone()).collect();
            for p in &g.proxies {
                if !old_proxy.contains(&p.listen) {
                    changes.push(ChangeEvent {
                        kind: ChangeKind::ExposureOpened,
                        guest_id: Some(g.id.clone()),
                        guest_name: Some(g.name.clone()),
                        summary: format!("实例 {} 新开放代理/端口转发 {}", g.name, p.listen),
                        before_hash: None,
                        after_hash: Some(g.raw_config_hash.clone()),
                        diff_json: Some(
                            serde_json::json!({ "listen": p.listen, "connect": p.connect }),
                        ),
                        detected_at: Utc::now(),
                    });
                }
            }
        } else {
            changes.push(ChangeEvent {
                kind: ChangeKind::Created,
                guest_id: Some(g.id.clone()),
                guest_name: Some(g.name.clone()),
                summary: format!("发现新实例 {} ({})", g.name, g.kind.label_zh()),
                before_hash: None,
                after_hash: Some(g.raw_config_hash.clone()),
                diff_json: None,
                detected_at: Utc::now(),
            });
        }
    }

    if snap.inventory_complete {
        for (id, old) in &prev_map {
            if !cur_ids.contains(id) {
                changes.push(ChangeEvent {
                    kind: ChangeKind::Deleted,
                    guest_id: Some(old.id.clone()),
                    guest_name: Some(old.name.clone()),
                    summary: format!("实例 {} 已从清单消失", old.name),
                    before_hash: Some(old.raw_config_hash.clone()),
                    after_hash: None,
                    diff_json: None,
                    detected_at: Utc::now(),
                });
            }
        }
    }

    for port in &snap.listening_ports {
        let all = port.address == "0.0.0.0" || port.address == "::" || port.address == "*";
        if all && AMP_PORTS.contains(&port.port) {
            findings.push(Finding {
                rule_key: "host.open_amplifier".into(),
                rule_version: RULE_VERSION,
                severity: Severity::Medium,
                guest_id: None,
                guest_name: None,
                title: "可能的放大/反射服务端口".into(),
                detail: format!(
                    "宿主机在 {}:{} 监听 {}（{}）",
                    port.address,
                    port.port,
                    port.protocol,
                    port.process.as_deref().unwrap_or("未知进程")
                ),
                expected: Some("不对公网开放可被滥用的 UDP/放大服务".into()),
                actual: Some(format!("{}:{}", port.address, port.port)),
                detected_at: Utc::now(),
                category: "exposure".into(),
                evidence: Some(serde_json::json!({"port": port.port, "process": port.process})),
            });
        }
        if port.port < 1024 && all {
            if matches!(port.port, 22 | 80 | 443) {
                continue;
            }
            findings.push(Finding {
                rule_key: "host.listen_all_interfaces".into(),
                rule_version: RULE_VERSION,
                severity: Severity::Low,
                guest_id: None,
                guest_name: None,
                title: "宿主机对外监听非标准端口".into(),
                detail: format!(
                    "{} {}:{} ({})",
                    port.protocol,
                    port.address,
                    port.port,
                    port.process.as_deref().unwrap_or("未知进程")
                ),
                expected: Some("尽量避免 0.0.0.0 暴露业务端口".into()),
                actual: Some(format!("{}:{}", port.address, port.port)),
                detected_at: Utc::now(),
                category: "exposure".into(),
                evidence: None,
            });
        }
    }

    (findings, changes)
}

fn review_guest(g: &GuestRecord) -> Vec<Finding> {
    let mut out = Vec::new();

    let privileged = truthy(g.security.get("security.privileged"));
    if privileged {
        out.push(finding(
            g,
            "incus.privileged",
            "isolation",
            Severity::Critical,
            "特权容器",
            "实例启用了 security.privileged=true，可接近宿主机 root 权限",
            Some("false".into()),
            Some("true".into()),
        ));
    }

    if truthy(g.security.get("security.nesting")) {
        out.push(finding(
            g,
            "incus.nesting",
            "isolation",
            Severity::Medium,
            "允许嵌套容器",
            "security.nesting=true 扩大了攻击面",
            Some("false".into()),
            Some("true".into()),
        ));
    }

    if truthy(g.security.get("security.syscalls.intercept.mknod"))
        || truthy(g.security.get("security.syscalls.intercept.setxattr"))
    {
        out.push(finding(
            g,
            "incus.syscall_intercept",
            "isolation",
            Severity::Medium,
            "启用 syscall 拦截能力",
            "security.syscalls.intercept.* 表明工作负载申请了额外内核能力",
            Some("默认关闭".into()),
            Some("true".into()),
        ));
    }

    if g.security
        .get("security.idmap.isolated")
        .map(|v| v == "false" || v == "0")
        .unwrap_or(false)
    {
        out.push(finding(
            g,
            "incus.idmap_isolated_off",
            "isolation",
            Severity::High,
            "未隔离 idmap",
            "security.idmap.isolated=false，用户命名空间隔离减弱",
            Some("true".into()),
            Some("false".into()),
        ));
    }

    if matches!(
        g.kind,
        GuestKind::IncusVmNat | GuestKind::IncusVmOther | GuestKind::QemuLibvirt
    ) && g
        .security
        .get("security.secureboot")
        .map(|v| v == "false")
        .unwrap_or(false)
    {
        out.push(finding(
            g,
            "guest.secureboot_off",
            "isolation",
            Severity::Low,
            "虚拟机未启用安全启动",
            "security.secureboot=false",
            Some("true".into()),
            Some("false".into()),
        ));
    }

    for m in &g.mounts {
        let sensitive = m.source.starts_with("/etc")
            || m.source.starts_with("/root")
            || m.source == "/"
            || m.source.starts_with("/home")
            || m.source.starts_with("/var/run/docker.sock")
            || m.source.contains("docker.sock")
            || m.source.starts_with("/proc")
            || m.source.starts_with("/sys");
        if sensitive {
            out.push(finding(
                g,
                "host.path_mount",
                "isolation",
                Severity::High,
                "敏感宿主机路径挂载",
                &format!("将 {} 挂载到客户机 {}", m.source, m.path),
                Some("避免挂载宿主机敏感目录".to_string()),
                Some(m.source.clone()),
            ));
        } else if !m.readonly {
            out.push(finding(
                g,
                "host.path_mount_rw",
                "isolation",
                Severity::Low,
                "可写宿主机目录挂载",
                &format!("读写挂载 {} → {}", m.source, m.path),
                Some("尽可能只读".to_string()),
                Some("rw".into()),
            ));
        }
    }

    for d in &g.passthrough {
        let sev = if d.device_type.contains("unix-char")
            || d.device_type.contains("unix-block")
            || d.device_type == "gpu"
            || d.device_type == "pci"
            || d.device_type == "usb"
        {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(finding(
            g,
            "device.passthrough",
            "isolation",
            sev,
            "设备直通",
            &format!(
                "设备 {} 类型 {} 源 {}",
                d.name,
                d.device_type,
                d.source.as_deref().unwrap_or("未报告")
            ),
            Some("仅在必要时空直通".to_string()),
            Some(d.device_type.clone()),
        ));
    }

    for p in &g.proxies {
        let listen = p.listen.to_lowercase();
        let exposed = listen.contains("0.0.0.0")
            || listen.contains("[::]")
            || listen.starts_with("::")
            || listen.contains("tcp::");
        let sev = if exposed {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(finding(
            g,
            "network.proxy_device",
            "exposure",
            sev,
            "端口转发 / 代理设备",
            &format!(
                "{} → {} ({})",
                p.listen,
                p.connect,
                p.protocol.as_deref().unwrap_or("?")
            ),
            Some("限制监听地址为内网或 localhost".to_string()),
            Some(p.listen.clone()),
        ));
        if exposed
            && PROXY_PORTS
                .iter()
                .any(|port| listen.contains(&format!(":{port}")))
        {
            out.push(finding(
                g,
                "guest.proxy_forward_public",
                "proxy",
                Severity::High,
                "对公网暴露的转发端口像代理入口",
                &format!("监听 {} 含常见代理端口", p.listen),
                Some("不对公网提供未授权代理".into()),
                Some(p.listen.clone()),
            ));
        }
    }

    for nic in &g.nics {
        let nt = nic.nictype.clone().unwrap_or_default();
        if matches!(g.kind, GuestKind::IncusLxc | GuestKind::IncusVmOther)
            && (nt == "macvlan" || nt == "ipvlan" || nt == "physical" || nt == "sriov")
        {
            out.push(finding(
                g,
                "network.raw_bridge",
                "exposure",
                Severity::Medium,
                "实例网卡直接接入物理或二层网络",
                &format!("网卡 {} nictype={}", nic.name, nt),
                Some("确认是否需要与宿主机同级暴露".into()),
                Some(nt),
            ));
        }
    }

    if matches!(g.kind, GuestKind::IncusVmNat) {
        out.push(finding(
            g,
            "network.incus_vm_nat",
            "exposure",
            Severity::Info,
            "Incus 虚拟机使用 NAT 网络",
            "Agent 根据网卡 nictype / 网络类型判定为 NAT",
            None,
            Some("nat".into()),
        ));
    }

    if matches!(
        g.capability,
        virtmirror_common::Capability::CollectionFailed
    ) {
        out.push(finding(
            g,
            "collect.failed",
            "collect",
            Severity::Medium,
            "实例采集失败",
            g.capability_note.as_deref().unwrap_or("采集失败，详情未知"),
            Some("collected".into()),
            Some("collection_failed".into()),
        ));
    }

    out
}

fn review_traffic(g: &GuestRecord, t: &GuestTraffic) -> Vec<Finding> {
    let mut out = Vec::new();
    if t.traffic_capability != "collected" {
        out.push(finding(
            g,
            "traffic.unattributed",
            "collect",
            Severity::Info,
            "流量未能归属到实例",
            t.traffic_note
                .as_deref()
                .unwrap_or("来源/去向 IP 未采集，未将缺失显示为零。"),
            Some("collected".into()),
            Some(t.traffic_capability.clone()),
        ));
        return out;
    }

    if t.connection_total >= 400 {
        out.push(finding_ev(
            g,
            "traffic.connection_pressure",
            "traffic",
            Severity::Medium,
            "连接数偏高",
            &format!("本次快照观察到 {} 条 conntrack", t.connection_total),
            Some("<400".into()),
            Some(t.connection_total.to_string()),
            serde_json::json!({"connections": t.connection_total, "tcp": t.tcp, "udp": t.udp}),
        ));
    }

    let public_dst: Vec<_> = t.dest_ips.iter().filter(|i| i.scope == "public").collect();
    if public_dst.len() >= 25 {
        out.push(finding_ev(
            g,
            "traffic.scan_fanout",
            "scan",
            Severity::High,
            "去向 IP 高度分散",
            &format!("公网去向地址 {} 个（已截断展示）", public_dst.len()),
            Some("<25 个公网去向".into()),
            Some(public_dst.len().to_string()),
            serde_json::json!({"dest_sample": public_dst.iter().take(8).map(|i| &i.ip).collect::<Vec<_>>() }),
        ));
    }

    let public_src = t.source_ips.iter().filter(|i| i.scope == "public").count();
    if public_src >= 40 {
        out.push(finding(
            g,
            "traffic.source_dispersion",
            "traffic",
            Severity::Low,
            "来源 IP 分散",
            &format!("入站公网来源约 {} 个", public_src),
            None,
            Some(public_src.to_string()),
        ));
    }

    if t.syn_in >= 30 && t.syn_in.saturating_mul(2) >= t.connection_total.max(1) {
        out.push(finding(
            g,
            "traffic.inbound_syn",
            "traffic",
            Severity::Medium,
            "入站 SYN 集中",
            "外部连接集中到本实例，可能受到扫描或突发访问，不作为主动攻击证据。",
            None,
            Some(t.syn_in.to_string()),
        ));
    }
    if t.syn_out >= 30 && t.syn_out.saturating_mul(2) >= t.connection_total.max(1) {
        out.push(finding(
            g,
            "traffic.syn_scan",
            "scan",
            Severity::High,
            "大量 SYN 状态连接",
            &format!("出站 SYN {} / 总连接 {}", t.syn_out, t.connection_total),
            Some("SYN 占比不高".into()),
            Some(t.syn_out.to_string()),
        ));
    }

    let smtp_peers = unique_remote(&t.flows, |f| {
        f.direction == "outbound" && SMTP_PORTS.contains(&f.remote_port) && is_public(&f.remote_ip)
    });
    if !smtp_peers.is_empty() {
        out.push(finding_ev(
            g,
            "traffic.smtp_outbound",
            "spam",
            Severity::Medium,
            "实例主动连接外部 SMTP",
            &format!("出站 SMTP 对端 {} 个", smtp_peers.len()),
            Some("未经批准不直连外部 MX".into()),
            Some(smtp_peers.join(",")),
            serde_json::json!({"peers": smtp_peers}),
        ));
    }
    if smtp_peers.len() >= 5 {
        out.push(finding(
            g,
            "traffic.smtp_fanout",
            "spam",
            Severity::High,
            "SMTP 去向分散",
            &format!("公网 SMTP 对端 {} 个", smtp_peers.len()),
            Some("<5".into()),
            Some(smtp_peers.len().to_string()),
        ));
    }

    let miner_flows: Vec<_> = t
        .flows
        .iter()
        .filter(|f| f.direction == "outbound" && MINER_PORTS.contains(&f.remote_port))
        .collect();
    if !miner_flows.is_empty() {
        out.push(finding_ev(
            g,
            "traffic.miner_port",
            "mining",
            Severity::High,
            "连接常见矿池端口",
            &format!(
                "出站矿池常用端口 {} 条，例如 {}:{}",
                miner_flows.len(),
                miner_flows[0].remote_ip,
                miner_flows[0].remote_port
            ),
            Some("无矿池端口出站".into()),
            Some(miner_flows[0].remote_port.to_string()),
            flows_ev(&miner_flows),
        ));
    }

    let c2_flows: Vec<_> = t
        .flows
        .iter()
        .filter(|f| C2_PORTS.contains(&f.remote_port) || C2_PORTS.contains(&f.local_port))
        .collect();
    if !c2_flows.is_empty() {
        out.push(finding_ev(
            g,
            "traffic.c2_port",
            "c2",
            Severity::High,
            "连接常见远控默认端口",
            &format!(
                "{} {}:{} ↔ {}:{}",
                c2_flows[0].direction,
                c2_flows[0].local_ip,
                c2_flows[0].local_port,
                c2_flows[0].remote_ip,
                c2_flows[0].remote_port
            ),
            Some("避免默认远控端口".into()),
            Some(c2_flows[0].remote_port.to_string()),
            flows_ev(&c2_flows),
        ));
    }

    let proxy_flows: Vec<_> = t
        .flows
        .iter()
        .filter(|f| PROXY_PORTS.contains(&f.remote_port) || PROXY_PORTS.contains(&f.local_port))
        .collect();
    if !proxy_flows.is_empty() {
        out.push(finding_ev(
            g,
            "traffic.proxy_port",
            "proxy",
            Severity::Medium,
            "观察到常见代理端口连接",
            &format!(
                "端口 {} / {}，对端 {}",
                proxy_flows[0].local_port, proxy_flows[0].remote_port, proxy_flows[0].remote_ip
            ),
            Some("核实是否授权代理".into()),
            Some(proxy_flows[0].remote_port.to_string()),
            flows_ev(&proxy_flows),
        ));
    }

    let ssh_peers = unique_remote(&t.flows, |f| {
        f.direction == "outbound" && f.remote_port == 22 && is_public(&f.remote_ip)
    });
    if ssh_peers.len() >= 8 {
        out.push(finding(
            g,
            "traffic.ssh_fanout",
            "scan",
            Severity::Medium,
            "对外 SSH 去向分散",
            &format!("公网 SSH 对端 {} 个", ssh_peers.len()),
            Some("<8".into()),
            Some(ssh_peers.len().to_string()),
        ));
    }

    out
}

fn review_process(
    g: Option<&GuestRecord>,
    _t: Option<&GuestTraffic>,
    p: &ProcessHint,
    host: bool,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let name = p.name.to_ascii_lowercase();
    let exe_base = p
        .exe
        .as_deref()
        .unwrap_or("")
        .trim_end_matches(" (deleted)")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let hit = |list: &[&str]| list.iter().any(|n| name == *n || exe_base == *n);
    let scope = if host { "宿主机" } else { "实例" };
    let gid = g.map(|x| x.id.clone());
    let gname = g.map(|x| x.name.clone());

    let mut push = |key: &str, cat: &str, sev: Severity, title: &str, detail: String| {
        out.push(Finding {
            rule_key: key.into(),
            rule_version: RULE_VERSION,
            severity: sev,
            guest_id: gid.clone(),
            guest_name: gname.clone(),
            title: title.into(),
            detail,
            expected: Some("核实授权与路径".into()),
            actual: Some(p.name.clone()),
            detected_at: Utc::now(),
            category: cat.into(),
            evidence: Some(serde_json::json!({
                "pid": p.pid,
                "name": p.name,
                "exe": p.exe,
                "flags": p.flags,
                "host": host,
            })),
        });
    };

    if hit(MINER_NAMES) {
        push(
            "process.miner",
            "mining",
            Severity::Critical,
            "发现挖矿程序名",
            format!(
                "{scope}进程 {} (pid {}) 路径 {}",
                p.name,
                p.pid,
                p.exe.as_deref().unwrap_or("未知")
            ),
        );
    }
    if hit(PROXY_NAMES) {
        push(
            "process.proxy_tool",
            "proxy",
            Severity::Medium,
            "发现代理/穿透工具进程名",
            format!(
                "{scope}进程 {} (pid {})。名称命中不能单独证明经营代理，需核实授权。",
                p.name, p.pid
            ),
        );
    }
    if hit(SCAN_NAMES) {
        push(
            "process.scan_tool",
            "scan",
            Severity::High,
            "发现扫描或爆破工具进程",
            format!("{scope}进程 {} (pid {})", p.name, p.pid),
        );
    }
    if hit(TUNNEL_NAMES) {
        push(
            "process.tunnel_tool",
            "proxy",
            Severity::Medium,
            "发现隧道或匿名网络工具",
            format!("{scope}进程 {} (pid {})", p.name, p.pid),
        );
    }
    if hit(MALWARE_NAMES) {
        push(
            "process.malware_name",
            "malware",
            Severity::High,
            "发现已知恶意活动常用伪装名",
            format!(
                "{scope}进程 {} (pid {}) 路径 {}",
                p.name,
                p.pid,
                p.exe.as_deref().unwrap_or("未知")
            ),
        );
    }
    if p.flags.iter().any(|f| f == "stratum_cmdline") {
        push(
            "process.stratum_cmdline",
            "mining",
            Severity::High,
            "命令行含 stratum 矿池地址",
            format!(
                "{scope}进程 {} 命中 Stratum 协议特征，未展示原始参数。",
                p.name
            ),
        );
    }
    if p.flags.iter().any(|f| f == "deleted_exe")
        && !lxc_runtime_memfd(p.exe.as_deref())
        && (!host || !ordinary_system_exe(p.exe.as_deref()))
    {
        push(
            "process.deleted_exe",
            "malware",
            Severity::High,
            "进程可执行文件已删除",
            format!(
                "{scope}进程 {} pid {} exe {}",
                p.name,
                p.pid,
                p.exe.as_deref().unwrap_or("未知")
            ),
        );
    }
    if p.flags.iter().any(|f| f == "tmp_exe") {
        push(
            "process.tmp_exe",
            "malware",
            Severity::Medium,
            "从临时目录执行",
            format!(
                "{scope}进程 {} pid {} exe {}",
                p.name,
                p.pid,
                p.exe.as_deref().unwrap_or("未知")
            ),
        );
    }
    out
}

fn unique_remote(
    flows: &[FlowObservation],
    pred: impl Fn(&FlowObservation) -> bool,
) -> Vec<String> {
    let mut s = BTreeSet::new();
    for f in flows {
        if pred(f) {
            s.insert(f.remote_ip.clone());
        }
    }
    s.into_iter().collect()
}

/// LXC/Incus maps its runtime through a memfd named liblxc. The kernel reports
/// that executable as `/memfd:liblxc (deleted)`. Other memfd names stay suspicious.
fn lxc_runtime_memfd(exe: Option<&str>) -> bool {
    let path = exe.unwrap_or("").trim_end_matches(" (deleted)");
    path == "/memfd:liblxc" || path == "memfd:liblxc"
}

fn ordinary_system_exe(exe: Option<&str>) -> bool {
    let path = exe.unwrap_or("").trim_end_matches(" (deleted)");
    path.starts_with("/usr/")
        || path.starts_with("/lib/")
        || path.starts_with("/lib64/")
        || path.starts_with("/bin/")
        || path.starts_with("/sbin/")
}

fn is_public(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>()
        .map(|a| match a {
            std::net::IpAddr::V4(v) => !(v.is_private() || v.is_loopback() || v.is_link_local()),
            std::net::IpAddr::V6(v) => {
                !(v.is_unique_local() || v.is_loopback() || v.is_unicast_link_local())
            }
        })
        .unwrap_or(false)
}

fn flows_ev(flows: &[&FlowObservation]) -> serde_json::Value {
    serde_json::json!(flows
        .iter()
        .take(6)
        .map(|f| serde_json::json!({
            "direction": f.direction,
            "protocol": f.protocol,
            "remote_ip": f.remote_ip,
            "remote_port": f.remote_port,
            "local_port": f.local_port,
            "state": f.state,
            "count": f.count,
        }))
        .collect::<Vec<_>>())
}

fn truthy(v: Option<&String>) -> bool {
    v.map(|s| s == "true" || s == "1").unwrap_or(false)
}

fn finding(
    g: &GuestRecord,
    key: &str,
    category: &str,
    severity: Severity,
    title: &str,
    detail: &str,
    expected: Option<String>,
    actual: Option<String>,
) -> Finding {
    finding_ev(
        g,
        key,
        category,
        severity,
        title,
        detail,
        expected,
        actual,
        serde_json::Value::Null,
    )
}

fn finding_ev(
    g: &GuestRecord,
    key: &str,
    category: &str,
    severity: Severity,
    title: &str,
    detail: &str,
    expected: Option<String>,
    actual: Option<String>,
    evidence: serde_json::Value,
) -> Finding {
    Finding {
        rule_key: key.into(),
        rule_version: RULE_VERSION,
        severity,
        guest_id: Some(g.id.clone()),
        guest_name: Some(g.name.clone()),
        title: title.into(),
        detail: detail.into(),
        expected,
        actual,
        detected_at: Utc::now(),
        category: category.into(),
        evidence: if evidence.is_null() {
            None
        } else {
            Some(evidence)
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use virtmirror_common::*;

    fn sample_guest(privileged: bool) -> GuestRecord {
        let mut security = BTreeMap::new();
        if privileged {
            security.insert("security.privileged".into(), "true".into());
        }
        GuestRecord {
            id: "g1".into(),
            name: "web".into(),
            project: Some("default".into()),
            kind: GuestKind::IncusLxc,
            status: GuestStatus::Running,
            autostart: Some(true),
            architecture: Some("x86_64".into()),
            description: None,
            created_at: None,
            spec: Default::default(),
            usage: Default::default(),
            nics: vec![],
            disks: vec![],
            mounts: vec![HostMount {
                name: "home".into(),
                source: "/etc/shadow".into(),
                path: "/mnt/shadow".into(),
                readonly: true,
            }],
            passthrough: vec![],
            proxies: vec![ProxyDevice {
                name: "http".into(),
                listen: "tcp:0.0.0.0:8080".into(),
                connect: "tcp:127.0.0.1:80".into(),
                protocol: Some("tcp".into()),
            }],
            snapshots: vec![],
            security,
            raw_config_hash: "abc".into(),
            capability: Capability::Collected,
            capability_note: None,
            collected_at: Utc::now(),
            rx_bytes: None,
            tx_bytes: None,
        }
    }

    #[test]
    fn detects_privileged_and_exposure() {
        let g = sample_guest(true);
        let findings = review_guest(&g);
        assert!(findings.iter().any(|f| f.rule_key == "incus.privileged"));
        assert!(findings.iter().any(|f| f.rule_key == "host.path_mount"));
        assert!(findings
            .iter()
            .any(|f| f.rule_key == "network.proxy_device"));
    }

    #[test]
    fn miner_port_and_process() {
        let g = sample_guest(false);
        let t = GuestTraffic {
            usage: Default::default(),
            guest_id: g.id.clone(),
            guest_name: g.name.clone(),
            traffic_capability: "collected".into(),
            flows: vec![FlowObservation {
                translated: None,
                direction: "outbound".into(),
                protocol: "tcp".into(),
                local_ip: "10.0.0.2".into(),
                local_port: 40000,
                remote_ip: "198.51.100.8".into(),
                remote_port: 3333,
                state: "ESTABLISHED".into(),
                count: 1,
                bytes: None,
                first_seen: None,
                last_seen: None,
            }],
            dest_ips: vec![IpObservation {
                ip: "198.51.100.8".into(),
                count: 1,
                scope: "public".into(),
                first_seen: None,
                last_seen: None,
            }],
            processes: vec![ProcessHint {
                pid: 9,
                name: "xmrig".into(),
                exe: Some("/tmp/xmrig".into()),
                cmdline: Some("xmrig stratum+tcp://pool:3333".into()),
                guest_id: Some(g.id.clone()),
                flags: vec!["tmp_exe".into(), "stratum_cmdline".into()],
            }],
            process_capability: "collected".into(),
            ..Default::default()
        };
        let mut f = review_traffic(&g, &t);
        f.extend(review_process(Some(&g), Some(&t), &t.processes[0], false));
        assert!(f.iter().any(|x| x.rule_key == "traffic.miner_port"));
        assert!(f.iter().any(|x| x.rule_key == "process.miner"));
        assert!(f.iter().any(|x| x.rule_key == "process.stratum_cmdline"));
    }

    #[test]
    fn host_system_deleted_exe_is_not_high_malware() {
        let host_sys = ProcessHint {
            pid: 11,
            name: "agetty".into(),
            exe: Some("/usr/sbin/agetty (deleted)".into()),
            cmdline: None,
            guest_id: None,
            flags: vec!["deleted_exe".into()],
        };
        let host_tmp = ProcessHint {
            pid: 12,
            name: "x".into(),
            exe: Some("/tmp/x (deleted)".into()),
            cmdline: None,
            guest_id: None,
            flags: vec!["deleted_exe".into()],
        };
        let guest = ProcessHint {
            pid: 13,
            name: "agetty".into(),
            exe: Some("/usr/sbin/agetty (deleted)".into()),
            cmdline: None,
            guest_id: Some("g1".into()),
            flags: vec!["deleted_exe".into()],
        };
        let g = sample_guest(false);
        assert!(review_process(None, None, &host_sys, true)
            .iter()
            .all(|f| f.rule_key != "process.deleted_exe"));
        assert!(review_process(None, None, &host_tmp, true)
            .iter()
            .any(|f| f.rule_key == "process.deleted_exe"));
        assert!(review_process(Some(&g), None, &guest, false)
            .iter()
            .any(|f| f.rule_key == "process.deleted_exe"));
        let lxc_memfd = ProcessHint {
            pid: 78090,
            name: "memfd:liblxc".into(),
            exe: Some("/memfd:liblxc (deleted)".into()),
            cmdline: None,
            guest_id: None,
            flags: vec!["deleted_exe".into()],
        };
        let other_memfd = ProcessHint {
            pid: 14,
            name: "payload".into(),
            exe: Some("/memfd:payload (deleted)".into()),
            cmdline: None,
            guest_id: None,
            flags: vec!["deleted_exe".into()],
        };
        assert!(review_process(None, None, &lxc_memfd, true)
            .iter()
            .all(|f| f.rule_key != "process.deleted_exe"));
        assert!(review_process(None, None, &other_memfd, true)
            .iter()
            .any(|f| f.rule_key == "process.deleted_exe"));
    }

    #[test]
    fn catalog_covers_core_categories() {
        let c = catalog();
        assert!(c.len() >= 30);
        let cats: BTreeSet<_> = c.iter().map(|x| x.category.as_str()).collect();
        for need in [
            "mining",
            "proxy",
            "spam",
            "scan",
            "c2",
            "malware",
            "isolation",
        ] {
            assert!(cats.contains(need), "missing {need}");
        }
    }
}
