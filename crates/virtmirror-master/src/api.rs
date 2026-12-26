use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;
use tower_http::{cors::CorsLayer, services::ServeDir, trace::TraceLayer};
use virtmirror_common::{sha256_hex, AgentReport, EnrollRequest, EnrollResponse, IngestResponse};

use crate::auth::{self, bearer_user};
use crate::config::Config;
use crate::db::Db;
use crate::review;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub cfg: Arc<Config>,
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/api/health", get(health))
        .route("/api/auth/login", post(login))
        .route("/api/dashboard", get(dashboard))
        .route("/api/operations", get(operations).post(update_operations))
        .route("/api/agents", get(list_agents))
        .route("/api/agents/{id}", get(agent_detail))
        .route("/api/agents/{id}/revoke", post(revoke_agent))
        .route("/api/guests", get(list_guests))
        .route("/api/guests/{agent_id}/{guest_id}", get(guest_detail))
        .route("/api/traffic", get(list_traffic))
        .route("/api/findings", get(list_findings))
        .route("/api/findings/{id}/review", post(review_finding))
        .route("/api/changes", get(list_changes))
        .route("/api/rules", get(list_rules))
        .route("/api/enroll/token", post(create_enroll_token))
        .route("/api/enroll", post(enroll_agent))
        .route("/api/agent/ingest", post(ingest))
        .route("/api/agent/install.sh", get(install_script))
        .route("/api/agent/manifest.json", get(agent_manifest))
        .route("/api/agent/binaries/{name}", get(agent_binary))
        .route(
            "/api/ai/profiles",
            get(list_ai_profiles).post(create_ai_profile),
        )
        .route("/api/ai/profiles/{id}", post(update_ai_profile))
        .route("/api/ai/profiles/{id}/delete", post(delete_ai_profile))
        .route(
            "/api/ai/profiles/{id}/default",
            post(set_default_ai_profile),
        )
        .route("/api/ai/test", post(test_ai))
        .route("/api/ai/review", post(run_ai_review))
        .route("/api/ai/preview", post(ai_preview))
        .route("/api/ai/reviews", get(list_ai_reviews))
        .route("/api/ai/status", get(ai_status))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            permissions,
        ))
        .with_state(state.clone());

    let static_dir = state.cfg.static_dir.clone();
    Router::new()
        .merge(api)
        .nest_service("/assets", ServeDir::new(static_dir.join("assets")))
        .fallback(get(spa_fallback).with_state(state))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
}

async fn health() -> Json<serde_json::Value> {
    Json(
        serde_json::json!({"ok": true, "name": "VirtMirror", "version": env!("CARGO_PKG_VERSION")}),
    )
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    #[serde(default)]
    otp: String,
}

async fn permissions(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let user = bearer_user(req.headers(), &st.cfg.jwt_secret).ok();
    let path = req.uri().path().to_string();
    let write = req.method() != axum::http::Method::GET;
    if user.as_deref() == Some(auth::VIEWER)
        && (!auth::viewer_enabled()
            || write
            || !(matches!(
                path.as_str(),
                "/api/dashboard"
                    | "/api/agents"
                    | "/api/guests"
                    | "/api/findings"
                    | "/api/changes"
                    | "/api/rules"
                    | "/api/traffic"
            ) || path.starts_with("/api/guests/")
                || path.starts_with("/api/agents/")))
    {
        return (StatusCode::FORBIDDEN, "只读账号无此权限").into_response();
    }
    let response = next.run(req).await;
    if let Some(actor) =
        user.filter(|_| write && response.status().is_success() && path != "/api/auth/login")
    {
        let c = st.db.conn.lock().unwrap();
        let _ = crate::ops::log(&c, &actor, "管理请求", &path, "成功");
    }
    response
}

async fn login(State(st): State<AppState>, Json(req): Json<LoginReq>) -> Response {
    static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let Ok(_permit) = LIMIT.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let viewer = req.username == auth::VIEWER;
    let db = st.db.clone();
    let user = req.username.clone();
    let accepted = tokio::task::spawn_blocking(move || {
        let ok = if viewer {
            auth::viewer_password(&req.password)
        } else {
            db.verify_admin(&req.username, &req.password)
                .unwrap_or(false)
        };
        ok && auth::second_factor(&db, &req.username, &req.otp, viewer)
    })
    .await
    .unwrap_or(false);
    if !accepted {
        tokio::time::sleep(std::time::Duration::from_millis(750)).await;
        return (StatusCode::UNAUTHORIZED, "用户名、密码或动态码错误").into_response();
    }
    let _ = crate::ops::log(&st.db.conn.lock().unwrap(), &user, "登录", "控制台", "成功");
    match auth::issue_jwt(&user, &st.cfg.jwt_secret, if viewer { 4 } else { 24 }) {
        Ok(token) => Json(serde_json::json!({"token":token,"username":user})).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn require_admin(st: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    bearer_user(headers, &st.cfg.jwt_secret)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()).into_response())
}

async fn dashboard(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.dashboard_stats_ext() {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn list_agents(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.list_agents() {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn revoke_agent(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.revoke_agent(&id) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct GuestsQuery {
    agent_id: Option<String>,
    q: Option<String>,
    kind: Option<String>,
    offset: Option<u32>,
    limit: Option<u32>,
}

async fn list_guests(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GuestsQuery>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.guest_page(
        q.agent_id.as_deref(),
        q.q.as_deref().unwrap_or(""),
        q.kind.as_deref().unwrap_or(""),
        q.offset.unwrap_or(0),
        i64::from(q.limit.unwrap_or(50).clamp(1, 101)),
    ) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct FindingsQuery {
    open: Option<bool>,
}

async fn list_findings(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FindingsQuery>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.list_findings(q.open.unwrap_or(true)) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn agent_detail(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    let agents = match st.db.list_agents() {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let Some(agent) = agents
        .into_iter()
        .find(|a| a.get("id").and_then(|x| x.as_str()) == Some(id.as_str()))
    else {
        return (StatusCode::NOT_FOUND, "Agent 不存在").into_response();
    };
    let guests = st.db.list_guests(Some(&id)).unwrap_or_default();
    let traffic = st.db.host_traffic(&id).ok().flatten();
    Json(serde_json::json!({
        "agent": agent,
        "guests": guests,
        "host_traffic": traffic,
    }))
    .into_response()
}

async fn guest_detail(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((agent_id, guest_id)): Path<(String, String)>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.guest_detail(&agent_id, &guest_id) {
        Ok(Some(mut v)) => {
            let dir = st.cfg.data_dir.clone();
            match tokio::task::spawn_blocking(move || {
                crate::geo::enrich(&dir, &mut v);
                v
            })
            .await
            {
                Ok(record) => Json(record).into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        Ok(None) => (StatusCode::NOT_FOUND, "实例不存在").into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct TrafficQuery {
    agent_id: Option<String>,
    q: Option<String>,
    ip: Option<std::net::IpAddr>,
    offset: Option<u32>,
    limit: Option<u32>,
}

async fn list_traffic(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TrafficQuery>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    let search = q.q.as_deref().unwrap_or("").trim();
    if search.len() > 256 {
        return (StatusCode::BAD_REQUEST, "搜索内容过长").into_response();
    }
    match st.db.list_traffic(
        q.agent_id.as_deref(),
        search,
        q.ip.map(|ip| ip.to_string()),
        q.limit.unwrap_or(50).clamp(1, 101),
        q.offset.unwrap_or(0),
    ) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn list_rules(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    Json(review::catalog()).into_response()
}

#[derive(Deserialize)]
struct FindingReviewReq {
    status: String,
    note: Option<String>,
}

async fn review_finding(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<FindingReviewReq>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    if req.note.as_deref().is_some_and(|v| v.len() > 2048) {
        return (StatusCode::BAD_REQUEST, "备注过长").into_response();
    }
    let actor = bearer_user(&headers, &st.cfg.jwt_secret).unwrap_or_default();
    match st
        .db
        .review_finding(id, &req.status, req.note.as_deref(), &actor)
    {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

async fn list_changes(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.list_changes(200) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct EnrollTokenReq {
    label: Option<String>,
}

async fn create_enroll_token(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EnrollTokenReq>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st
        .db
        .create_enroll_token(req.label.as_deref(), st.cfg.enroll_token_ttl_secs)
    {
        Ok((token, expires_at)) => {
            let master_url = display_master_url(&st.cfg);
            let install = format!(
                "curl -fsSL '{master_url}/api/agent/install.sh' | sudo bash -s -- --master '{master_url}' --token '{token}'"
            );
            Json(serde_json::json!({
                "token": token,
                "expires_at": expires_at,
                "install_command": install,
                "ttl_secs": st.cfg.enroll_token_ttl_secs,
            }))
            .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn enroll_agent(State(st): State<AppState>, Json(req): Json<EnrollRequest>) -> Response {
    if let Err(e) = st.db.consume_enroll_token(&req.token) {
        return (StatusCode::UNAUTHORIZED, e.to_string()).into_response();
    }
    match st.db.create_agent(
        &req.hostname,
        &req.agent_version,
        &req.arch,
        &req.os,
        &req.capabilities,
    ) {
        Ok((agent_id, secret)) => {
            let master_url = display_master_url(&st.cfg);
            Json(EnrollResponse {
                agent_id,
                agent_secret: secret,
                master_url,
                collect_interval_secs: st.cfg.collect_interval_secs,
                heartbeat_interval_secs: st.cfg.heartbeat_interval_secs,
            })
            .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn ingest(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    // Peek agent id for secret lookup
    let agent_id = match headers
        .get(virtmirror_common::headers::AGENT_ID)
        .and_then(|v| v.to_str().ok())
    {
        Some(id) => id.to_string(),
        None => return (StatusCode::UNAUTHORIZED, "缺少 Agent ID").into_response(),
    };

    let secret = match st.db.agent_secret_hash(&agent_id) {
        Ok(Some(s)) => s,
        Ok(None) => return (StatusCode::UNAUTHORIZED, "未知或已吊销的 Agent").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    // In v0.1 secret_hash column stores the raw shared secret (high-entropy random).
    let auth = match auth::verify_agent_hmac(
        &headers,
        "POST",
        "/api/agent/ingest",
        &body,
        &secret,
        st.cfg.max_timestamp_skew_secs,
    ) {
        Ok(a) => a,
        Err(e) => return (e.status(), e.message()).into_response(),
    };

    if auth.agent_id != agent_id {
        return (StatusCode::UNAUTHORIZED, "Agent ID 不一致").into_response();
    }

    match st.db.check_and_store_nonce(&agent_id, &auth.nonce) {
        Ok(true) => {}
        Ok(false) => return (StatusCode::UNAUTHORIZED, "nonce 重用").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }

    let report: AgentReport = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("JSON 无效: {e}")).into_response(),
    };

    let body_hash = sha256_hex(&body);

    let (collect, heartbeat, refresh, focus) = crate::ops::cadence(
        &st.db,
        &agent_id,
        st.cfg.collect_interval_secs,
        st.cfg.heartbeat_interval_secs,
    );
    let compact = matches!(&report, AgentReport::TrafficSnapshot { .. });
    match report {
        AgentReport::Heartbeat {
            agent_id: aid,
            agent_version,
            hostname,
            inventory_hash,
            ..
        } => {
            if aid != agent_id {
                return (StatusCode::BAD_REQUEST, "agent_id 不匹配").into_response();
            }
            if let Err(e) =
                st.db
                    .touch_agent_heartbeat(&aid, &hostname, &agent_version, &inventory_hash)
            {
                return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
            }
            Json(IngestResponse {
                ok: true,
                persisted: false,
                collect_interval_secs: collect,
                heartbeat_interval_secs: heartbeat,
                force_full_next: refresh,
                supports_traffic_snapshot: true,
                supports_guest_delta: true,
                focus_guest: focus.clone(),
                message: None,
            })
            .into_response()
        }
        AgentReport::TrafficSnapshot {
            agent_id: aid,
            snapshot,
            batch_id,
        }
        | AgentReport::FullSnapshot {
            agent_id: aid,
            snapshot,
            batch_id,
        } => {
            if aid != agent_id {
                return (StatusCode::BAD_REQUEST, "agent_id 不匹配").into_response();
            }
            match st.db.batch_already_persisted(&batch_id, &body_hash) {
                Ok(Some(true)) => {
                    return Json(IngestResponse {
                        ok: true,
                        persisted: false,
                        collect_interval_secs: collect,
                        heartbeat_interval_secs: heartbeat,
                        force_full_next: refresh,
                        supports_traffic_snapshot: true,
                        supports_guest_delta: true,
                        focus_guest: focus.clone(),
                        message: Some("幂等：批次已存在".into()),
                    })
                    .into_response();
                }
                Ok(None) => {}
                Ok(Some(false)) => unreachable!(),
                Err(e) => {
                    return (StatusCode::CONFLICT, e.to_string()).into_response();
                }
            }

            if snapshot.collected_at > chrono::Utc::now() + chrono::Duration::seconds(300) {
                return (StatusCode::BAD_REQUEST, "采集时间超前，请检查宿主机时钟").into_response();
            }
            let db = st.db.clone();
            let has_focus = snapshot.traffic.focus.is_some();
            let persisted = match tokio::task::spawn_blocking(move || {
                db.ingest_snapshot(&aid, snapshot, &batch_id, &body_hash, compact)
            })
            .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
                }
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            Json(IngestResponse {
                ok: true,
                persisted: persisted == Some(true),
                collect_interval_secs: collect,
                heartbeat_interval_secs: heartbeat,
                force_full_next: persisted.is_none()
                    || (compact && refresh)
                    || (!has_focus && focus.is_some()),
                supports_traffic_snapshot: true,
                supports_guest_delta: true,
                focus_guest: if compact || !has_focus { focus } else { None },
                message: None,
            })
            .into_response()
        }
    }
}

async fn agent_manifest(State(st): State<AppState>) -> Response {
    let bin_dir = &st.cfg.bin_dir;
    let mut agents = serde_json::Map::new();
    for arch in ["amd64", "arm64"] {
        // Prefer arch-suffixed name, fall back to plain virtmirror-agent for amd64
        let candidates = [
            bin_dir.join(format!("virtmirror-agent-{arch}")),
            if arch == "amd64" {
                bin_dir.join("virtmirror-agent")
            } else {
                bin_dir.join(format!("virtmirror-agent-{arch}"))
            },
        ];
        for path in candidates {
            if path.is_file() {
                match std::fs::read(&path) {
                    Ok(bytes) => {
                        let sha = virtmirror_common::sha256_hex(&bytes);
                        agents.insert(
                            arch.to_string(),
                            serde_json::json!({
                                "name": path.file_name().and_then(|s| s.to_str()).unwrap_or("virtmirror-agent"),
                                "sha256": sha,
                                "size": bytes.len(),
                                "url": format!("/api/agent/binaries/{}", path.file_name().and_then(|s| s.to_str()).unwrap_or("virtmirror-agent")),
                            }),
                        );
                        break;
                    }
                    Err(_) => continue,
                }
            }
        }
    }
    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "agents": agents,
    }))
    .into_response()
}

async fn agent_binary(State(st): State<AppState>, Path(name): Path<String>) -> Response {
    if name.contains('/') || name.contains("..") || !name.starts_with("virtmirror-agent") {
        return (StatusCode::BAD_REQUEST, "非法文件名").into_response();
    }
    let path = st.cfg.bin_dir.join(&name);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let sha = virtmirror_common::sha256_hex(&bytes);
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/octet-stream")
                .header("x-virtmirror-sha256", sha)
                .header(
                    "content-disposition",
                    "attachment; filename=\"virtmirror-agent\"",
                )
                .body(axum::body::Body::from(bytes))
                .unwrap_or_else(|_| {
                    (StatusCode::INTERNAL_SERVER_ERROR, "构造响应失败").into_response()
                })
        }
        Err(_) => (
            StatusCode::NOT_FOUND,
            "二进制不存在，请将 virtmirror-agent 放到主控 --bin-dir",
        )
            .into_response(),
    }
}

async fn install_script(State(st): State<AppState>) -> Response {
    let master = display_master_url(&st.cfg);
    let script = format!(
        r#"#!/bin/bash
set -euo pipefail
MASTER=""
TOKEN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --master) MASTER="$2"; shift 2;;
    --token) TOKEN="$2"; shift 2;;
    *) echo "未知参数: $1"; exit 1;;
  esac
done
MASTER="${{MASTER:-{master}}}"
if [[ -z "$TOKEN" ]]; then echo "需要 --token"; exit 1; fi
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) echo "不支持的架构: $ARCH"; exit 1;;
esac
BIN_DIR=/usr/local/bin
DATA_DIR=/var/lib/virtmirror-agent
umask 077
mkdir -p "$DATA_DIR"
command -v timeout >/dev/null || {{ echo "需安装 coreutils timeout"; exit 1; }}
WORK=$(mktemp -d)
trap 'rm -f "$WORK/manifest.json" "$WORK/virtmirror-agent"; rmdir "$WORK"' EXIT
# Ubuntu 24.04 默认没有 /proc/net/nf_conntrack，且通常未装 conntrack 用户态工具。
# 仅在安装阶段补齐只读采集依赖，运行期不再安装软件包。
if [[ ! -r /proc/net/nf_conntrack && ! -r /proc/net/ip_conntrack ]] || ! command -v conntrack >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "安装 conntrack 以便只读采集连接跟踪…"
    apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq conntrack || echo "警告: conntrack 安装失败，流量去向可能无法采集"
  fi
fi
if [[ ! -r /proc/net/nf_conntrack ]]; then
  modprobe nf_conntrack 2>/dev/null || true
fi
cd "$WORK"
echo "获取 Agent 清单…"
curl -fsSL "$MASTER/api/agent/manifest.json" -o manifest.json
NAME=$(python3 -c "import json;d=json.load(open('manifest.json'));a=d.get('agents',{{}}).get('$ARCH') or {{}}; print(a.get('name',''))" 2>/dev/null || true)
SHA=$(python3 -c "import json;d=json.load(open('manifest.json'));a=d.get('agents',{{}}).get('$ARCH') or {{}}; print(a.get('sha256',''))" 2>/dev/null || true)
URL=$(python3 -c "import json;d=json.load(open('manifest.json'));a=d.get('agents',{{}}).get('$ARCH') or {{}}; print(a.get('url',''))" 2>/dev/null || true)
if [[ -z "$NAME" || -z "$SHA" || -z "$URL" ]]; then
  echo "清单中无 $ARCH 二进制"; cat manifest.json; exit 1
fi
echo "下载 $NAME …"
curl -fsSL "$MASTER$URL" -o virtmirror-agent
GOT=$(sha256sum virtmirror-agent | awk '{{print $1}}')
if [[ "$GOT" != "$SHA" ]]; then
  echo "SHA256 校验失败: expected=$SHA got=$GOT"; exit 1
fi
echo "SHA256 校验通过"
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet virtmirror-agent.service; then
  echo "检测到正在运行的 virtmirror-agent，先停止以便替换二进制"
  systemctl stop virtmirror-agent.service || true
fi
install -m 0755 virtmirror-agent "$BIN_DIR/virtmirror-agent"
KEEP_ENROLL=0
if [[ -f "$DATA_DIR/config.json" ]]; then
  OLD_MASTER=$(python3 -c "import json;print(json.load(open('$DATA_DIR/config.json')).get('master_url','').rstrip('/'))" 2>/dev/null || true)
  if [[ "$OLD_MASTER" == "${{MASTER%/}}" ]]; then
    KEEP_ENROLL=1
    echo "保留已有 Agent 登记，避免同一宿主机重复注册"
  fi
fi
if [[ "$KEEP_ENROLL" != "1" ]]; then
  "$BIN_DIR/virtmirror-agent" enroll --master "$MASTER" --token "$TOKEN" --data-dir "$DATA_DIR"
fi
cat >/etc/systemd/system/virtmirror-agent.service <<'UNIT'
[Unit]
Description=VirtMirror Agent (照妖镜)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/virtmirror-agent run --data-dir /var/lib/virtmirror-agent
Restart=on-failure
RestartSec=5
MemoryMax=128M
CPUQuota=20%
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload || true
  systemctl enable virtmirror-agent.service || true
  systemctl restart virtmirror-agent.service || true
  echo "已重启 systemd 服务 virtmirror-agent"
  systemctl show virtmirror-agent.service -p MemoryMax -p CPUQuotaInCorePercents -p ActiveState --no-pager || true
else
  echo "当前环境无可用 systemd，请手动: virtmirror-agent run --data-dir $DATA_DIR"
fi
echo "VirtMirror Agent 安装完成"
"#
    );
    (
        StatusCode::OK,
        [("content-type", "text/x-shellscript; charset=utf-8")],
        script,
    )
        .into_response()
}

#[derive(Deserialize)]
struct AiProfileUpdatePath {
    // unused; path id used
}

async fn list_ai_profiles(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.list_ai_profiles() {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn create_ai_profile(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::ai::AiProfileUpsert>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.upsert_ai_profile(&st.cfg.jwt_secret, None, &req) {
        Ok(id) => Json(serde_json::json!({"ok": true, "id": id})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

async fn update_ai_profile(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<crate::ai::AiProfileUpsert>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.upsert_ai_profile(&st.cfg.jwt_secret, Some(id), &req) {
        Ok(id) => Json(serde_json::json!({"ok": true, "id": id})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

async fn delete_ai_profile(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.delete_ai_profile(id) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn set_default_ai_profile(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.set_default_ai_profile(id) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct AiTestReq {
    profile_id: Option<i64>,
    base_url: Option<String>,
    api_key: Option<String>,
    model: Option<String>,
    timeout_secs: Option<u64>,
}

async fn test_ai(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AiTestReq>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    let (base_url, model, key, timeout) = if let (Some(u), Some(m), Some(k)) =
        (req.base_url.clone(), req.model.clone(), req.api_key.clone())
    {
        (u, m, k, req.timeout_secs.unwrap_or(30))
    } else {
        match st
            .db
            .get_ai_profile_secret(&st.cfg.jwt_secret, req.profile_id)
        {
            Ok((_id, u, m, k, t)) => (u, m, k, t),
            Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        }
    };
    match crate::ai::test_connection(&base_url, &key, &model, timeout).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

async fn run_ai_review(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::ai::AiReviewRequest>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match crate::ai::run_deep_review(st.db.clone(), &st.cfg.jwt_secret, req).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

async fn list_ai_reviews(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.list_ai_reviews(100) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn ai_status(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    let profiles = st.db.list_ai_profiles().unwrap_or_default();
    let enabled = profiles.iter().any(|p| p.has_api_key);
    Json(serde_json::json!({
        "enabled": enabled,
        "profile_count": profiles.len(),
        "default_profile": profiles.iter().find(|p| p.is_default).map(|p| &p.name),
        "note": if enabled { "已配置模型，可人工触发深度审查" } else { "未配置模型，AI 深度审查未启用；规则引擎仍正常工作" },
    })).into_response()
}

fn display_master_url(cfg: &Config) -> String {
    if let Some(url) = cfg.public_url.as_ref() {
        return url.trim_end_matches('/').to_string();
    }
    let bind = &cfg.bind;
    let host = if bind.ip().is_unspecified() {
        // Avoid http://0.0.0.0 which containers/clients cannot use as destination
        "127.0.0.1".to_string()
    } else {
        bind.ip().to_string()
    };
    format!("http://{}:{}", host, bind.port())
}

async fn spa_fallback(State(st): State<AppState>) -> Response {
    let index = st.cfg.static_dir.join("index.html");
    match std::fs::read_to_string(&index) {
        Ok(html) => Html(html).into_response(),
        Err(_) => Html::<String>(
            r#"<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>VirtMirror</title></head>
<body style="font-family:sans-serif;padding:2rem">
<h1>VirtMirror 照妖镜</h1>
<p>前端尚未构建。API 健康检查：<a href="/api/health">/api/health</a></p>
</body></html>"#
                .to_string(),
        )
        .into_response(),
    }
}

async fn operations(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<crate::ops::Query>,
) -> Response {
    let actor = match require_admin(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match crate::ops::query(&st.db, &actor, q, &st.cfg.data_dir) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}
async fn update_operations(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::ops::Change>,
) -> Response {
    let actor = match require_admin(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match crate::ops::change(&st.db, &actor, req) {
        Ok(()) => Json(serde_json::json!({"ok":true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

async fn ai_preview(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::ai::AiReviewRequest>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers).await {
        return r;
    }
    match st.db.build_ai_evidence(
        &req.scope,
        req.agent_id.as_deref(),
        req.guest_id.as_deref(),
        req.finding_ids.as_deref(),
    ) {
        Ok(v) => {
            Json(serde_json::json!({"evidence":v,"digest":sha256_hex(v.to_string().as_bytes())}))
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}
