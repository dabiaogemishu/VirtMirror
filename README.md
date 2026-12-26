# VirtMirror（照妖镜）

虚拟化审查台：主控面板 + 宿主机 Agent，统一审查 **Incus LXC**、**Incus KVM（NAT）**、**独立 QEMU/KVM** 的资产状态、配置暴露、变更、流量去向与违规线索。当前版本 **1.0.2**。

> 本地开发变更见 [采集、反查与升级说明](docs/collection-upgrade.md)。现有验收报告未覆盖这些改动。

[审查策略、投诉反查、告警、权限和升级工具](docs/policy-and-resources.md)

## 设计要点

- **主控只审查**：不依赖外部主面板；自带管理员登录。
- **Agent 主动出站**：HTTPS 上报，宿主机无需开放端口；策略随响应下发。
- **低占用为核心目标**：默认分钟级采集；配置与流量摘要哈希未变则只发心跳；SQLite WAL；Agent systemd 建议 `MemoryMax=128M` / `CPUQuota=20%`。
- **只读默认**：仅采集宿主机侧数据，不 `incus exec`，不启停实例，不抓包。
- **流量观测**：读取 conntrack / ARP / DHCP 租约 / 网卡计数器快照，按实例展示来源 IP、去向 IP、端口、协议、方向与次数；无法观测时在界面标明原因。
- **基础审查规则**：覆盖隔离暴露、挖矿、代理隧道、垃圾邮件、扫描、远控端口与可疑进程，并保留误报说明。
- **三类实例统一模型**，Incus 使用 `--all-projects`；NAT 分类优先采用明确的网卡类型和默认项目受管网络的 NAT 配置。
- **LLM 深度审查（可选）**：OpenAI 兼容接口；API Key 加密存储；仅人工触发；结论与规则引擎分开显示。

## 架构

```
浏览器 → Nginx 反代 → VirtMirror 主控 (Docker Compose: Rust/Axum + SQLite + 前端)
                         ↑ 主动 HTTPS
                    Agent (Rust) → Incus / libvirt / QEMU / 端口与防火墙
```

## 主控部署（仅支持 Docker Compose）

主控**只支持** Docker Compose 部署，便于整机迁移：拷贝安装目录下的 `data/`、`.env` 与 compose 相关文件即可。

### 一键安装脚本（推荐）

在 Ubuntu / Debian 上：

```bash
curl -fsSL https://raw.githubusercontent.com/dabiaogemishu/VirtMirror/main/install.sh -o install.sh
sudo bash install.sh
```

中文交互菜单提供：

1. **环境依赖检查与安装**：Docker Engine、Compose 插件、Nginx、Certbot  
2. **部署主控**：从本仓库拉取源码 → 生成强随机管理员密码与 JWT → `docker compose build && up` → 配置 Nginx 反代  
3. **状态检查**：容器、健康接口、Nginx、证书有效期  
4. **彻底卸载**：容器/镜像、数据、Nginx 站点、证书、安装目录（需确认）

访问方式：

| 模式 | 说明 |
|------|------|
| **IP 访问** | 默认 HTTP→HTTPS，使用**自签名证书**（公共 CA 不能为裸 IP 签发正式证书；浏览器会提示不受信任）。也可用 `--http-only` 仅 HTTP。 |
| **域名访问** | Let's Encrypt 正式证书，`certbot` 自动申请；`certbot.timer` / cron 续期，续期后 reload Nginx。 |

非交互示例：

```bash
# 依赖
sudo bash install.sh --action deps --yes

# IP 部署（自签名 HTTPS）
sudo bash install.sh --action deploy --mode ip --ip 203.0.113.10 --yes

# 域名部署
sudo bash install.sh --action deploy --mode domain --domain panel.example.com --email ops@example.com --yes

# 状态 / 卸载
sudo bash install.sh --action status
sudo bash install.sh --action uninstall --yes
```

默认安装目录：`/opt/virtmirror`。首次部署会把管理员密码**打印一次**（同时写入 `/opt/virtmirror/.env`，权限 600）。

> 安装脚本从 GitHub `main` 分支归档拉取 `Dockerfile` / `compose`，**不依赖 Release 产物**。仓库尚无 `main` 代码时无法远程安装。

### 手动 Compose（开发/调试）

```bash
cp .env.example .env
# 编辑 .env：设置 VIRTMIRROR_ADMIN_PASS 与 VIRTMIRROR_JWT_SECRET（勿使用弱口令）
docker compose build
docker compose up -d
```

默认将端口发布到 `127.0.0.1:8787`，仅本机可达，由 Nginx 对外。健康检查：`GET /api/health`。

镜像内包含前端静态资源与 Agent 二进制（`amd64` / `arm64`），面板「接入安装」的 `/api/agent/manifest.json` 与 `/api/agent/binaries/{name}` 可直接用于 SHA256 校验安装。

## 安装 Agent

1. 在面板「接入安装」生成一次性命令（令牌约 20 分钟有效，仅一次）。  
2. 在宿主机执行该命令：从主控下载 Agent、校验 SHA256、enroll、安装 systemd 服务。

## LLM 深度审查

管理员 →「LLM 设置」：OpenAI 兼容 Base URL、API Key、模型名。Key 加密落库，不回显；深度审查仅人工触发。

## 目录

| 路径 | 说明 |
|------|------|
| `crates/` | Rust 工作区：common / master / agent |
| `web/` | React + TypeScript 中文界面 |
| `Dockerfile` / `docker-compose.yml` | 主控多阶段构建与编排 |
| `install.sh` | 中文安装部署脚本 |
| `fixtures/` | 无真实虚拟化时的夹具 |
| `.github/workflows/` | **CI**（检查/测试）与 **Build**（发布构建产物）分开 |

## 开发

需要 Rust 1.88、Node 20+。

```bash
cargo test --workspace
cargo build --release -p virtmirror-master -p virtmirror-agent
cd web && npm ci && npm run build
```

## 许可证

MIT，见 [LICENSE](./LICENSE)。

## 反代对外地址

Docker Compose / Nginx 反代部署时，请在 `.env` 设置 `VIRTMIRROR_PUBLIC_URL`（例如 `https://virtmirror.example.com`）。`install.sh` 在 IP/域名模式部署时会自动写入。未设置时，Agent 登记可能得到 `http://127.0.0.1:8787`。
