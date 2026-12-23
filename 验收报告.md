# VirtMirror v0.1.0 验收报告（续：Ubuntu 环境）

- **时间**：2026-12-23（Asia/Shanghai）
- **说明**：未更换云电脑 Debian 宿主机系统；通过 **Incus 导入官方 Ubuntu rootfs** 创建 Ubuntu 验收环境。

## Ubuntu 环境如何创建

| 版本 | 方法 | 结果 |
|------|------|------|
| **Ubuntu 24.04 LTS (noble)** | 从 images.linuxcontainers.org 下载 `incus.tar.xz` + `rootfs.tar.xz`，`incus image import`，`incus launch` | **成功**。容器内 `systemd` 为 PID 1，`systemctl is-system-running=running` |
| **Ubuntu 22.04 LTS (jammy)** | 同上，导入到非默认 Incus 项目 `review` | **成功**。实例 `u22-safe` 在 project=review 中运行 |

宿主机仍为 Debian 13；虚拟化审查的目标发行版在 Incus 容器内验证。

## 本轮修复 / 补齐

1. **Agent 安装流**：主控提供 `/api/agent/manifest.json` 与 `/api/agent/binaries/{name}`；安装脚本下载后 **SHA256 校验**，再 enroll + 写 systemd 单元。
2. **libvirt 采集回退**：`virsh` 因无 D-Bus 失败时，只读解析 `/etc/libvirt/qemu/*.xml`（仍只读）。
3. **libvirt URI**：优先 `qemu:///system`。
4. **SQLite WAL**：全量入库后 `TRUNCATE` checkpoint，心跳 `PASSIVE` checkpoint，避免 WAL 无限涨。
5. **安装命令**：bind `0.0.0.0` 时展示为 `127.0.0.1`，避免生成不可达地址。

## 资源占用（10 分钟稳态，采集 20s / 心跳 10s）

采样 20 次（约 01:32–01:42，Asia/Shanghai）：

| 指标 | 最小 | 最大 | 平均 |
|------|------|------|------|
| 主控 RSS | 28864 KB（≈28.2 MiB） | 29028 KB（≈28.3 MiB） | ≈28.3 MiB |
| 主控 CPU% | 0.0 | 2.3（启动瞬间） | ≈0.1 |
| Agent RSS | 6200 KB（≈6.1 MiB） | 6856 KB（≈6.7 MiB） | ≈6.6 MiB |
| Agent CPU% | 0.0 | 0.0 | 0.0 |
| SQLite 主库 | 4096 B | 4096 B | 4096 B |
| WAL（修复前观察） | 曾涨至 ≈1.2 MiB | — | 已加 checkpoint |

单次夹具/真实采集 Agent max RSS 仍约 **6–7 MiB**。

## 场景结果

| 场景 | 结果 | 说明 |
|------|------|------|
| Ubuntu 24.04 容器创建 | **通过** | `u24-priv`、`u24-safe` |
| Ubuntu 22.04 + 非默认项目 | **通过** | project `review` / `u22-safe` |
| 容器内 systemd 为 PID1 | **通过** | Ubuntu 24.04 |
| amd64 二进制在 Ubuntu 上运行 | **通过** | 动态链接 glibc；`ldd` 正常；`--help`/collect 可用 |
| 真实 Incus 采集（含 all-projects） | **通过** | 3 实例：特权+nesting+host 挂载+proxy；安全容器；review 项目 |
| 规则发现（特权/挂载/proxy/nesting） | **通过** | |
| 变更追踪：改配置 / 新暴露 | **通过** | `changed` + `exposure_opened` |
| 变更追踪：删除实例 | **通过** | 完整清单下记 `deleted`，active 列表移除 |
| SHA256 安装下载 | **通过** | manifest + 校验一致 |
| 在 Ubuntu 容器内执行安装脚本 | **通过** | SHA256 通过、enroll、systemd **active**、`MemoryMax=128M`、`CPUQuota=20%`（显示 200ms） |
| 错误签名拒绝 | **通过** | HTTP 401 |
| 主控宕机 → outbox 落盘 | **通过** | |
| mock LLM 深度审查 | **通过** | advisory_only；Key 不回显 |
| 独立 QEMU 进程检测 | **通过** | `standalone-accept`（TCG 进程） |
| libvirt 域采集 | **通过** | `tcg-accept-vm`，**软件模拟（非真实 KVM）**；域可 define/start（TCG） |
| Incus KVM 虚拟机 | **本机不可测** | 无 `/dev/kvm` |
| 真实硬件加速 KVM | **待真实宿主机** | |
| arm64 二进制 | **未交叉编译** | |
| 在 Ubuntu 上从源码完整 cargo 构建 | **未做** | 已验证预编译 amd64 在 Ubuntu 24.04 可运行 |

## 仍需真实 Incus/QEMU（KVM）宿主机验证

- 硬件加速的 Incus VM / QEMU KVM 行为与性能
- 长期多节点占用与磁盘 IO
- 生产网络下的防火墙/DNAT 对照
- 真实 LLM 接口效果

## 结论

云电脑 **不必改成 Ubuntu**：用 Incus 导入 Ubuntu 24.04/22.04 即可覆盖你常用发行版上的 Agent 安装、systemd 限额与 glibc 兼容性。第一版在 Ubuntu 容器 + 真实 Incus LXC + TCG QEMU/libvirt 路径上验收通过；真实 KVM 仍待你的宿主机。
