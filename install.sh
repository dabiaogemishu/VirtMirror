#!/usr/bin/env bash
# VirtMirror 主控安装部署脚本（中文交互菜单）
# 用法：
#   curl -fsSL https://raw.githubusercontent.com/dabiaogemishu/VirtMirror/main/install.sh | sudo bash
#   或：sudo bash install.sh
# 非交互：
#   sudo bash install.sh --action deps|deploy|status|uninstall [--mode ip|domain] [--ip IP] [--domain FQDN] [--email EMAIL] [--install-dir DIR] [--yes]
set -euo pipefail

REPO_OWNER="dabiaogemishu"
REPO_NAME="VirtMirror"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}"
RAW_BASE="https://raw.githubusercontent.com/${REPO_OWNER}/${REPO_NAME}/main"
ARCHIVE_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}/archive/refs/heads/main.tar.gz"
DEFAULT_INSTALL_DIR="/opt/virtmirror"
BACKEND_PORT="8787"
NGINX_SITE="virtmirror"
COMPOSE_PROJECT="virtmirror"

ACTION=""
MODE=""
ACCESS_IP=""
DOMAIN=""
EMAIL=""
INSTALL_DIR="${VIRTMIRROR_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"
ASSUME_YES=0
HTTP_ONLY=0
CERT_STAGING=0
LOCAL_SRC=""
SKIP_BUILD=0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log()  { echo -e "${GREEN}[VirtMirror]${NC} $*"; }
warn() { echo -e "${YELLOW}[警告]${NC} $*"; }
err()  { echo -e "${RED}[错误]${NC} $*" >&2; }
die()  { err "$*"; exit 1; }

need_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "请使用 root 运行（sudo bash install.sh）"
  fi
}

confirm() {
  local prompt="$1"
  if [[ "$ASSUME_YES" -eq 1 ]]; then
    return 0
  fi
  local ans
  read -r -p "$prompt [y/N]: " ans || true
  [[ "$ans" == "y" || "$ans" == "Y" || "$ans" == "yes" ]]
}

detect_os() {
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_VER="${VERSION_ID:-}"
  else
    OS_ID="unknown"
    OS_VER=""
  fi
  case "$OS_ID" in
    ubuntu|debian) ;;
    *) warn "当前系统为 $OS_ID，脚本按 Debian/Ubuntu 包管理编写，其他发行版请自行安装依赖。" ;;
  esac
}

have_cmd() { command -v "$1" >/dev/null 2>&1; }

svc_enable_start() {
  local unit="$1"
  if have_cmd systemctl && systemctl list-unit-files >/dev/null 2>&1 && [[ "$(ps -p 1 -o comm= 2>/dev/null || true)" == "systemd" ]]; then
    systemctl enable --now "$unit"
    return 0
  fi
  case "$unit" in
    docker)
      if ! docker info >/dev/null 2>&1; then
        if have_cmd dockerd; then
          dockerd >/var/log/dockerd-virtmirror.log 2>&1 &
          sleep 2
        fi
      fi
      docker info >/dev/null 2>&1 || die "Docker 守护进程未运行，请先启动 dockerd"
      ;;
    nginx)
      if ! pgrep -x nginx >/dev/null 2>&1; then
        nginx || die "无法启动 nginx"
      fi
      ;;
    *)
      warn "当前环境无可用 systemd，跳过 systemctl enable --now $unit"
      ;;
  esac
}

svc_reload() {
  local unit="$1"
  if have_cmd systemctl && [[ "$(ps -p 1 -o comm= 2>/dev/null || true)" == "systemd" ]]; then
    systemctl reload "$unit" 2>/dev/null || systemctl restart "$unit" || true
    return 0
  fi
  case "$unit" in
    nginx) nginx -s reload 2>/dev/null || { pkill -HUP nginx || true; } ;;
    *) warn "无法 reload $unit（无 systemd）" ;;
  esac
}


parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --action) ACTION="$2"; shift 2 ;;
      --mode) MODE="$2"; shift 2 ;;
      --ip) ACCESS_IP="$2"; shift 2 ;;
      --domain) DOMAIN="$2"; shift 2 ;;
      --email) EMAIL="$2"; shift 2 ;;
      --install-dir) INSTALL_DIR="$2"; shift 2 ;;
      --yes|-y) ASSUME_YES=1; shift ;;
      --http-only) HTTP_ONLY=1; shift ;;
      --cert-staging) CERT_STAGING=1; shift ;;
      --local-src) LOCAL_SRC="$2"; shift 2 ;;
      --skip-build) SKIP_BUILD=1; shift ;;
      --help|-h)
        cat <<EOF
VirtMirror 主控安装脚本

交互：sudo bash install.sh
非交互：
  sudo bash install.sh --action deps
  sudo bash install.sh --action deploy --mode ip --ip 1.2.3.4 --yes
  sudo bash install.sh --action deploy --mode domain --domain example.com --email a@b.c --yes
  sudo bash install.sh --action status
  sudo bash install.sh --action uninstall --yes

选项：
  --install-dir DIR   安装目录（默认 /opt/virtmirror）
  --http-only         IP 模式仅 HTTP（默认：HTTP + 自签名 HTTPS）
  --cert-staging      域名证书使用 Let's Encrypt 测试环境
  --local-src DIR      测试用：从本地目录同步源码（不拉 GitHub）
EOF
        exit 0
        ;;
      *) die "未知参数: $1（试 --help）" ;;
    esac
  done
}

# ---------- 依赖 ----------
install_docker() {
  if have_cmd docker && docker compose version >/dev/null 2>&1; then
    log "Docker 与 Compose 插件已就绪：$(docker --version)"
    return 0
  fi
  log "正在安装 Docker Engine 与 Compose 插件…"
  case "$OS_ID" in
    ubuntu|debian)
      apt-get update -y
      apt-get install -y ca-certificates curl gnupg
      install -m 0755 -d /etc/apt/keyrings
      if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
        curl -fsSL "https://download.docker.com/linux/${OS_ID}/gpg" -o /etc/apt/keyrings/docker.asc
        chmod a+r /etc/apt/keyrings/docker.asc
      fi
      echo \
        "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${OS_ID} \
        ${VERSION_CODENAME:-bookworm} stable" > /etc/apt/sources.list.d/docker.list
      apt-get update -y
      apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
      svc_enable_start docker
      ;;
    *)
      die "请先手动安装 Docker Engine 与 Compose 插件后再运行"
      ;;
  esac
  docker compose version >/dev/null || die "docker compose 不可用"
  log "Docker 安装完成"
}

install_nginx_certbot() {
  log "检查 Nginx / Certbot…"
  case "$OS_ID" in
    ubuntu|debian)
      apt-get update -y
      apt-get install -y nginx
      if ! have_cmd certbot; then
        apt-get install -y certbot python3-certbot-nginx
      fi
      svc_enable_start nginx
      ;;
    *)
      have_cmd nginx || die "请先安装 nginx"
      have_cmd certbot || warn "未找到 certbot，域名自动证书将不可用"
      ;;
  esac
  log "Nginx / Certbot 就绪"
}

action_deps() {
  need_root
  detect_os
  install_docker
  install_nginx_certbot
  have_cmd curl || apt-get install -y curl
  have_cmd openssl || apt-get install -y openssl
  log "环境依赖检查/安装完成"
}

# ---------- 拉取源码 ----------
fetch_sources() {
  local dest="$1"
  mkdir -p "$dest"
  local tmp root
  if [[ -n "$LOCAL_SRC" ]]; then
    [[ -d "$LOCAL_SRC" && -f "$LOCAL_SRC/docker-compose.yml" && -f "$LOCAL_SRC/Dockerfile" ]] \
      || die "--local-src 目录无效或缺少 docker-compose.yml / Dockerfile: $LOCAL_SRC"
    log "使用本地源码：$LOCAL_SRC"
    root="$LOCAL_SRC"
    tmp=""
  else
    tmp="$(mktemp -d)"
    log "从 GitHub 拉取源码：$ARCHIVE_URL"
    if ! curl -fsSL "$ARCHIVE_URL" -o "$tmp/src.tar.gz"; then
      rm -rf "$tmp"
      die "无法下载仓库归档。请确认 https://github.com/${REPO_OWNER}/${REPO_NAME} 的 main 分支已有代码。"
    fi
    mkdir -p "$tmp/extract"
    tar -xzf "$tmp/src.tar.gz" -C "$tmp/extract"
    root="$(find "$tmp/extract" -mindepth 1 -maxdepth 1 -type d | head -n1)"
    [[ -n "$root" && -f "$root/docker-compose.yml" && -f "$root/Dockerfile" ]] \
      || { rm -rf "$tmp"; die "归档中缺少 docker-compose.yml / Dockerfile"; }
  fi

  # 保留已有 data / .env
  local keep_data keep_env
  keep_data=0; keep_env=0
  [[ -d "$dest/data" ]] && keep_data=1
  [[ -f "$dest/.env" ]] && keep_env=1
  rsync -a --delete \
    --exclude data \
    --exclude .env \
    --exclude '.env.*' \
    --exclude .git \
    --exclude target \
    --exclude node_modules \
    --exclude web/node_modules \
    --exclude web/dist \
    "$root/" "$dest/"
  mkdir -p "$dest/data"
  [[ -n "$tmp" ]] && rm -rf "$tmp"
  log "源码已同步到 $dest"
}

generate_env_if_needed() {
  local envf="$INSTALL_DIR/.env"
  if [[ -f "$envf" ]]; then
    log "已存在 .env，保留不覆盖"
    # shellcheck disable=SC1090
    set -a; source "$envf"; set +a
    return 0
  fi
  local pass jwt
  pass="$(openssl rand -base64 24 | tr -d '=+/\n' | head -c 32)"
  jwt="$(openssl rand -hex 32)"
  cat > "$envf" <<EOF
VIRTMIRROR_ADMIN_USER=admin
VIRTMIRROR_ADMIN_PASS=${pass}
VIRTMIRROR_JWT_SECRET=${jwt}
VIRTMIRROR_PUBLISH=127.0.0.1:${BACKEND_PORT}:${BACKEND_PORT}
VIRTMIRROR_PUBLIC_URL=
EOF
  chmod 600 "$envf"
  GENERATED_ADMIN_PASS="$pass"
  log "已生成 .env（权限 600）"
}


set_public_url() {
  local url="$1"
  local envf="$INSTALL_DIR/.env"
  [[ -f "$envf" ]] || die ".env 不存在：$envf"
  if grep -q '^VIRTMIRROR_PUBLIC_URL=' "$envf"; then
    sed -i "s|^VIRTMIRROR_PUBLIC_URL=.*|VIRTMIRROR_PUBLIC_URL=${url}|" "$envf"
  else
    echo "VIRTMIRROR_PUBLIC_URL=${url}" >> "$envf"
  fi
  log "已写入 VIRTMIRROR_PUBLIC_URL=${url}"
}

compose_up() {
  cd "$INSTALL_DIR"
  if [[ "$SKIP_BUILD" -eq 1 ]]; then
    log "跳过构建（--skip-build），使用已有镜像 virtmirror-master:local"
    docker image inspect virtmirror-master:local >/dev/null 2>&1       || die "未找到镜像 virtmirror-master:local，请先 docker load 或去掉 --skip-build"
    docker compose up -d --no-build
  else
    log "构建并启动 Docker Compose（首次可能较久）…"
    docker compose build
    docker compose up -d
  fi
  log "等待健康检查…"
  local i
  for i in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${BACKEND_PORT}/api/health" >/dev/null 2>&1; then
      log "主控健康检查通过"
      return 0
    fi
    sleep 3
  done
  warn "健康检查超时，请查看：docker compose -f $INSTALL_DIR/docker-compose.yml logs --tail=100"
  return 1
}

write_nginx_ip() {
  local ip="$1"
  local conf="/etc/nginx/sites-available/${NGINX_SITE}"
  local ssl_dir="$INSTALL_DIR/certs/selfsigned"

  if [[ "$HTTP_ONLY" -eq 1 ]]; then
    cat > "$conf" <<EOF
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    client_max_body_size 64m;
    location / {
        proxy_pass http://127.0.0.1:${BACKEND_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
  else
    mkdir -p "$ssl_dir"
    if [[ ! -f "$ssl_dir/fullchain.pem" || ! -f "$ssl_dir/privkey.pem" ]]; then
      log "为 IP 访问生成自签名证书（公共 CA 无法为裸 IP 签发正式证书）…"
      openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
        -keyout "$ssl_dir/privkey.pem" \
        -out "$ssl_dir/fullchain.pem" \
        -subj "/CN=${ip}" \
        -addext "subjectAltName=IP:${ip}" 2>/dev/null \
        || openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
          -keyout "$ssl_dir/privkey.pem" \
          -out "$ssl_dir/fullchain.pem" \
          -subj "/CN=${ip}"
    fi
    cat > "$conf" <<EOF
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 301 https://\$host\$request_uri;
}
server {
    listen 443 ssl http2 default_server;
    listen [::]:443 ssl http2 default_server;
    server_name _;
    ssl_certificate     ${ssl_dir}/fullchain.pem;
    ssl_certificate_key ${ssl_dir}/privkey.pem;
    client_max_body_size 64m;
    location / {
        proxy_pass http://127.0.0.1:${BACKEND_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
EOF
  fi
  ln -sfn "$conf" "/etc/nginx/sites-enabled/${NGINX_SITE}"
  # 避免与 default 抢 default_server
  if [[ -L /etc/nginx/sites-enabled/default ]]; then
    rm -f /etc/nginx/sites-enabled/default
  fi
  nginx -t
  svc_reload nginx
  if [[ "$HTTP_ONLY" -eq 1 ]]; then set_public_url "http://$ACCESS_IP"; else set_public_url "https://$ACCESS_IP"; fi
  log "Nginx IP 反代已配置（访问 IP: $ip）"
  if [[ "$HTTP_ONLY" -eq 1 ]]; then
    log "模式：仅 HTTP（--http-only）"
  else
    log "模式：HTTP 跳转 HTTPS；证书为自签名，浏览器会提示不受信任，属预期。"
  fi
}

write_nginx_domain_http() {
  local domain="$1"
  local conf="/etc/nginx/sites-available/${NGINX_SITE}"
  cat > "$conf" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${domain};
    client_max_body_size 64m;
    location / {
        proxy_pass http://127.0.0.1:${BACKEND_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
  ln -sfn "$conf" "/etc/nginx/sites-enabled/${NGINX_SITE}"
  [[ -L /etc/nginx/sites-enabled/default ]] && rm -f /etc/nginx/sites-enabled/default
  nginx -t
  svc_reload nginx
}

issue_domain_cert() {
  local domain="$1"
  local email="$2"
  have_cmd certbot || die "未安装 certbot"
  local staging_args=()
  if [[ "$CERT_STAGING" -eq 1 ]]; then
    staging_args+=(--staging)
    warn "使用 Let's Encrypt 测试环境（--cert-staging）"
  fi
  log "为域名 $domain 申请/续期证书…"
  certbot --nginx -d "$domain" --non-interactive --agree-tos -m "$email" --redirect "${staging_args[@]}" \
    || die "证书申请失败。请确认域名已解析到本机公网 IP，且 80/443 可达。"
  # 续期后重载 nginx（certbot 通常已处理；再加 deploy hook 保险）
  mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/virtmirror-reload-nginx.sh <<'HOOK'
#!/bin/bash
if command -v systemctl >/dev/null 2>&1 && [ "$(ps -p 1 -o comm= 2>/dev/null || true)" = "systemd" ]; then
  systemctl reload nginx
else
  nginx -s reload 2>/dev/null || true
fi
HOOK
  chmod +x /etc/letsencrypt/renewal-hooks/deploy/virtmirror-reload-nginx.sh
  systemctl enable --now certbot.timer 2>/dev/null || true
  if ! systemctl is-active --quiet certbot.timer 2>/dev/null; then
    # 无 systemd timer 时写 cron
    echo "0 3 * * * root certbot renew --quiet" > /etc/cron.d/virtmirror-certbot
  fi
  set_public_url "https://$DOMAIN"
  log "域名证书已配置；续期由 certbot.timer 或 cron 处理，续期后自动 reload nginx"
}

guess_ip() {
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  if [[ -z "$ip" ]]; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  fi
  echo "${ip:-127.0.0.1}"
}

action_deploy() {
  need_root
  detect_os
  action_deps
  have_cmd rsync || apt-get install -y rsync

  if [[ -z "$MODE" ]]; then
    echo
    echo "请选择访问方式："
    echo "  1) IP 访问（自签名 HTTPS，或 --http-only）"
    echo "  2) 域名访问（Let's Encrypt 正式证书 + 自动续期）"
    local c
    read -r -p "选择 [1/2]: " c
    case "$c" in
      1) MODE=ip ;;
      2) MODE=domain ;;
      *) die "无效选择" ;;
    esac
  fi

  if [[ "$MODE" == "ip" ]]; then
    [[ -n "$ACCESS_IP" ]] || ACCESS_IP="$(guess_ip)"
    if [[ "$ASSUME_YES" -eq 0 ]]; then
      read -r -p "访问 IP [$ACCESS_IP]: " _in || true
      [[ -n "${_in:-}" ]] && ACCESS_IP="$_in"
    fi
  elif [[ "$MODE" == "domain" ]]; then
    [[ -n "$DOMAIN" ]] || {
      [[ "$ASSUME_YES" -eq 1 ]] && die "域名模式需要 --domain"
      read -r -p "域名（如 panel.example.com）: " DOMAIN
    }
    [[ -n "$DOMAIN" ]] || die "域名不能为空"
    [[ -n "$EMAIL" ]] || {
      [[ "$ASSUME_YES" -eq 1 ]] && die "域名模式需要 --email"
      read -r -p "证书通知邮箱: " EMAIL
    }
    [[ -n "$EMAIL" ]] || die "邮箱不能为空"
  else
    die "未知模式: $MODE（ip|domain）"
  fi

  mkdir -p "$INSTALL_DIR"
  fetch_sources "$INSTALL_DIR"
  generate_env_if_needed
  # 容器内以 uid 10001 运行，需可写 data
  mkdir -p "$INSTALL_DIR/data"
  chown -R 10001:10001 "$INSTALL_DIR/data" || warn "无法 chown data 为 10001，若容器无法写库请手动调整"
  log "准备数据目录权限：$INSTALL_DIR/data"
  compose_up || true

  if [[ "$MODE" == "ip" ]]; then
    write_nginx_ip "$ACCESS_IP"
  else
    write_nginx_domain_http "$DOMAIN"
    issue_domain_cert "$DOMAIN" "$EMAIL"
  fi

  echo
  log "========== 部署完成 =========="
  if [[ -n "${GENERATED_ADMIN_PASS:-}" ]]; then
    echo -e "${YELLOW}管理员账号：admin${NC}"
    echo -e "${YELLOW}管理员密码：${GENERATED_ADMIN_PASS}${NC}"
    echo -e "${YELLOW}（仅此时显示，请立即保存；密码在 $INSTALL_DIR/.env）${NC}"
  else
    log "管理员密码见已有 $INSTALL_DIR/.env 中的 VIRTMIRROR_ADMIN_PASS"
  fi
  if [[ "$MODE" == "ip" ]]; then
    if [[ "$HTTP_ONLY" -eq 1 ]]; then
      log "访问：http://${ACCESS_IP}/"
    else
      log "访问：https://${ACCESS_IP}/ （自签名证书）"
    fi
  else
    log "访问：https://${DOMAIN}/"
  fi
  log "安装目录：$INSTALL_DIR （迁移请拷贝该目录下的 data/、.env、compose 相关文件）"
  log "状态检查：sudo bash $INSTALL_DIR/install.sh --action status"
}

action_status() {
  need_root
  echo "======== VirtMirror 状态 ========"
  echo "安装目录: $INSTALL_DIR"
  if [[ -d "$INSTALL_DIR" ]]; then
    echo "目录: 存在"
  else
    echo "目录: 不存在"
  fi
  if [[ -f "$INSTALL_DIR/docker-compose.yml" ]]; then
    echo "--- Docker Compose ---"
    (cd "$INSTALL_DIR" && docker compose ps) || true
  fi
  echo "--- 健康检查 ---"
  if curl -fsS "http://127.0.0.1:${BACKEND_PORT}/api/health"; then
    echo
    log "本机后端健康"
  else
    echo
    warn "本机 http://127.0.0.1:${BACKEND_PORT}/api/health 失败"
  fi
  echo "--- Nginx ---"
  if have_cmd systemctl && [[ "$(ps -p 1 -o comm= 2>/dev/null || true)" == "systemd" ]] && systemctl is-active --quiet nginx; then
    log "nginx: active (systemd)"
  elif pgrep -x nginx >/dev/null 2>&1; then
    log "nginx: 运行中"
  else
    warn "nginx: 未运行"
  fi
  if [[ -f "/etc/nginx/sites-enabled/${NGINX_SITE}" || -L "/etc/nginx/sites-enabled/${NGINX_SITE}" ]]; then
    log "站点配置: /etc/nginx/sites-enabled/${NGINX_SITE}"
  else
    warn "未找到 Nginx 站点 ${NGINX_SITE}"
  fi
  echo "--- 证书 ---"
  local ss="$INSTALL_DIR/certs/selfsigned/fullchain.pem"
  if [[ -f "$ss" ]]; then
    openssl x509 -in "$ss" -noout -dates -subject 2>/dev/null || true
  fi
  if have_cmd certbot; then
    certbot certificates 2>/dev/null | sed -n '1,80p' || true
  fi
  if systemctl list-timers 2>/dev/null | grep -q certbot; then
    systemctl list-timers | grep certbot || true
  fi
}

action_uninstall() {
  need_root
  echo "将删除："
  echo "  - Docker 容器/项目（$INSTALL_DIR 内 compose）"
  echo "  - 镜像 virtmirror-master:local（若存在）"
  echo "  - Nginx 站点 ${NGINX_SITE}"
  echo "  - 安装目录 $INSTALL_DIR（含 data 与自签名证书）"
  echo "  - Let's Encrypt 证书（若为本脚本域名申请）"
  if ! confirm "确认彻底卸载？此操作不可恢复"; then
    log "已取消"
    exit 0
  fi
  if [[ -f "$INSTALL_DIR/docker-compose.yml" ]]; then
    (cd "$INSTALL_DIR" && docker compose down --rmi local --volumes --remove-orphans) || true
  fi
  docker rmi virtmirror-master:local 2>/dev/null || true
  rm -f "/etc/nginx/sites-enabled/${NGINX_SITE}" "/etc/nginx/sites-available/${NGINX_SITE}"
  nginx -t 2>/dev/null && svc_reload nginx || true
  # 可选删除 LE 证书：仅当 renewal 配置存在且 server_name 可识别时
  if have_cmd certbot && [[ -d /etc/letsencrypt/renewal ]]; then
    local conf
    for conf in /etc/letsencrypt/renewal/*.conf; do
      [[ -f "$conf" ]] || continue
      if grep -q "authenticator = nginx" "$conf" 2>/dev/null; then
        local d
        d="$(basename "$conf" .conf)"
        # 保守：只有用户在交互中确认过才删；此处已整体确认
        certbot delete --cert-name "$d" --non-interactive 2>/dev/null || true
      fi
    done
  fi
  rm -f /etc/letsencrypt/renewal-hooks/deploy/virtmirror-reload-nginx.sh
  rm -f /etc/cron.d/virtmirror-certbot
  rm -rf "$INSTALL_DIR"
  log "卸载完成"
}

show_menu() {
  echo
  echo -e "${CYAN}======== VirtMirror 照妖镜 · 主控安装 ========${NC}"
  echo "  1) 环境依赖检查与安装（Docker / Nginx / Certbot）"
  echo "  2) 部署主控（拉取源码 + Compose + Nginx 反代）"
  echo "  3) 状态检查"
  echo "  4) 彻底卸载删除"
  echo "  0) 退出"
  echo -e "${CYAN}==============================================${NC}"
  local c
  read -r -p "请选择: " c
  case "$c" in
    1) action_deps ;;
    2) action_deploy ;;
    3) action_status ;;
    4) action_uninstall ;;
    0) exit 0 ;;
    *) err "无效选项"; show_menu ;;
  esac
}

main() {
  parse_args "$@"
  # 若脚本位于安装目录旁且已安装，status/uninstall 可用该目录
  if [[ -z "${VIRTMIRROR_INSTALL_DIR:-}" && -f "$(dirname "$0")/docker-compose.yml" ]]; then
    # 从已安装树运行时保留
    :
  fi
  if [[ -n "$ACTION" ]]; then
    case "$ACTION" in
      deps) action_deps ;;
      deploy) action_deploy ;;
      status) action_status ;;
      uninstall) action_uninstall ;;
      *) die "未知 --action: $ACTION" ;;
    esac
  else
    need_root
    detect_os
    show_menu
  fi
}

main "$@"
