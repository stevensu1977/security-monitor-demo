mod athena_jobs;
mod aws;
mod baseline;
mod config;
mod credential_report;
mod demo;
mod model;
mod store;

use crate::{
    athena_jobs::{AthenaJob, AthenaJobRecord, AthenaTask, MAX_ACTIVE},
    aws::{Aws, athena_query, queue_worker},
    baseline::{Kit, ResultFilter},
    config::{Config, queue_region, valid_region},
    credential_report::{AccessKey, CredentialReport},
    model::{AuditRequest, AuditResult, Json, now},
    store::{EventFilter, OverviewFilter, Store},
};
use anyhow::Context;
use axum::{
    Json as ResponseJson, Router,
    extract::{Path as RoutePath, Query, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Semaphore};
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone, Default, Serialize)]
struct Job {
    running: bool,
    started_at: Option<String>,
    finished_at: Option<String>,
    error: Option<String>,
}

struct App {
    config: Config,
    store: Store,
    aws: Arc<Aws>,
    kit: Kit,
    sync: Mutex<Job>,
    scan: Mutex<Job>,
    queues: Arc<Mutex<BTreeMap<String, Json>>>,
    audit_slots: Semaphore,
}

type Shared = Arc<App>;

type Api<T> = Result<ResponseJson<T>, ApiError>;
struct ApiError(StatusCode, String);

impl ApiError {
    fn invalid(message: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, message.into())
    }
    fn busy(message: impl Into<String>) -> Self {
        Self(StatusCode::CONFLICT, message.into())
    }
    fn aws(error: anyhow::Error) -> Self {
        Self(StatusCode::BAD_GATEWAY, error.to_string())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        tracing::error!(%error, "API request failed");
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "服务端操作失败，请检查后台日志。".into(),
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, ResponseJson(json!({"error":self.1}))).into_response()
    }
}

async fn require_token(State(app): State<Shared>, request: Request, next: Next) -> Response {
    if let Some(secret) = &app.config.token {
        let supplied = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let valid = supplied
            .is_some_and(|token| bool::from(Sha256::digest(token).ct_eq(&Sha256::digest(secret))));
        if !valid {
            return ApiError(
                StatusCode::UNAUTHORIZED,
                "请输入有效的控制台访问令牌。".into(),
            )
            .into_response();
        }
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

#[derive(Deserialize)]
struct OverviewQuery {
    days: Option<i64>,
    #[serde(default)]
    recent_filter: OverviewFilter,
}

#[derive(Deserialize)]
struct EventStatus {
    status: String,
}

async fn overview(State(app): State<Shared>, Query(query): Query<OverviewQuery>) -> Api<Json> {
    let overview = app
        .store
        .overview(query.days.unwrap_or(7), query.recent_filter)
        .await?;
    let baseline = app.store.get("baseline").await?.unwrap_or_default();
    let mut response = json!(overview);
    let summary = app.kit.summary(&baseline);
    response["baseline"] = json!({"total":app.kit.controls.len(),"counts":summary["counts"],"generated_at":summary["generated_at"]});
    response["snapshot_at"] =
        app.store.get("sync").await?.unwrap_or_default()["finished_at"].clone();
    Ok(ResponseJson(response))
}

async fn events(
    State(app): State<Shared>,
    Query(filter): Query<EventFilter>,
) -> Api<store::EventPage> {
    Ok(ResponseJson(app.store.events(filter).await?))
}

async fn event_status(
    State(app): State<Shared>,
    axum::extract::Path(id): axum::extract::Path<String>,
    ResponseJson(request): ResponseJson<EventStatus>,
) -> Api<Json> {
    if !matches!(
        request.status.as_str(),
        "OPEN" | "ACKNOWLEDGED" | "RESOLVED"
    ) {
        return Err(ApiError::invalid("无效的事件状态"));
    }
    if !app.store.set_status(id, request.status.clone()).await? {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "没有可更新的告警记录".into(),
        ));
    }
    Ok(ResponseJson(json!({"status":request.status})))
}

async fn integrations(State(app): State<Shared>) -> Api<Json> {
    let sync_job = app.sync.lock().await.clone();
    let queue_status = app.queues.lock().await;
    let queues = app.config.queues.iter().map(|url| json!({"name":url.rsplit('/').next(),"region":queue_region(url),"status":queue_status.get(url)})).collect::<Vec<_>>();
    let queues = if app.config.demo {
        json!([{"name":"security-monitor-demo","region":"us-east-1","status":{"checked_at":now(),"received":14,"rejected":0,"error":null}}])
    } else {
        json!(queues)
    };
    drop(queue_status);
    let athena = app.config.athena.as_ref().map(|a| json!({"database":a.database,"table":a.table,"workgroup":a.workgroup,"region":a.region,"date_partition":a.date_partition}));
    let athena = if app.config.demo {
        json!({"database":"security_audit","table":"trail_events_example","workgroup":"security-monitor","region":"us-east-1","date_partition":"day"})
    } else {
        json!(athena)
    };
    Ok(ResponseJson(
        json!({"mode":if app.config.demo {"demo"} else {"aws"},"regions":app.config.regions,"security_hub_regions":app.config.security_hub_regions,"queues":queues,"athena":athena,
        "sync":app.store.get("sync").await?,"sync_job":sync_job,"retention_days":app.config.retention_days,"refresh_seconds":app.config.refresh_secs}),
    ))
}

async fn baseline(State(app): State<Shared>) -> Api<Json> {
    let report = app.store.get("baseline").await?.unwrap_or_default();
    let mut summary = app.kit.summary(&report);
    summary["job"] = json!(&*app.scan.lock().await);
    Ok(ResponseJson(summary))
}

async fn credential_report(State(app): State<Shared>) -> Api<CredentialReport> {
    let report = if app.config.demo {
        demo::credential_report()?
    } else {
        app.aws
            .credential_report(&app.config.regions[0])
            .await
            .map_err(ApiError::aws)?
    };
    Ok(ResponseJson(report))
}

async fn generate_credential_report(
    State(app): State<Shared>,
) -> Result<(StatusCode, ResponseJson<CredentialReport>), ApiError> {
    if !app.config.demo {
        app.aws
            .generate_credential_report(&app.config.regions[0])
            .await
            .map_err(ApiError::aws)?;
    }
    Ok((
        StatusCode::ACCEPTED,
        ResponseJson(CredentialReport::InProgress),
    ))
}

#[derive(Deserialize)]
struct AccessKeyQuery {
    user: String,
}

async fn access_keys(
    State(app): State<Shared>,
    Query(query): Query<AccessKeyQuery>,
) -> Api<Vec<AccessKey>> {
    let user = &query.user;
    if user.is_empty()
        || user.len() > 64
        || !user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_+=,.@-".contains(&c))
    {
        return Err(ApiError::invalid("IAM 用户名格式无效"));
    }
    let keys = if app.config.demo {
        demo::access_keys(user)?
    } else {
        app.aws
            .access_keys(&app.config.regions[0], user)
            .await
            .map_err(ApiError::aws)?
    };
    Ok(ResponseJson(keys))
}

async fn baseline_results(
    State(app): State<Shared>,
    Query(filter): Query<ResultFilter>,
) -> Api<Json> {
    Ok(ResponseJson(baseline::results(
        app.store.get("baseline").await?.unwrap_or_default(),
        filter,
    )))
}

async fn baseline_report(State(app): State<Shared>) -> Result<Response, ApiError> {
    let report = app
        .store
        .get("baseline")
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "暂无基线报告".into()))?;
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            "attachment; filename=baseline-report.json",
        )],
        ResponseJson(report),
    )
        .into_response())
}

async fn start_sync(
    State(app): State<Shared>,
) -> Result<(StatusCode, ResponseJson<Json>), ApiError> {
    let mut job = app.sync.lock().await;
    if job.running {
        return Err(ApiError::busy("数据同步正在运行"));
    }
    *job = Job {
        running: true,
        started_at: Some(now()),
        ..Job::default()
    };
    drop(job);
    tokio::spawn(async move {
        let result = async {
            let report = if app.config.demo {
                demo::sync()
            } else {
                let snapshot = app.store.get("sync").await?.unwrap_or_default();
                app.aws.sync(&app.config, &app.store, &snapshot).await?
            };
            app.store.put("sync", report).await
        }
        .await;
        finish(&app.sync, result).await;
    });
    Ok((StatusCode::ACCEPTED, ResponseJson(json!({"running":true}))))
}

async fn start_scan(
    State(app): State<Shared>,
) -> Result<(StatusCode, ResponseJson<Json>), ApiError> {
    let mut job = app.scan.lock().await;
    if job.running {
        return Err(ApiError::busy("基线扫描正在运行"));
    }
    *job = Job {
        running: true,
        started_at: Some(now()),
        ..Job::default()
    };
    drop(job);
    tokio::spawn(async move {
        let result = async {
            let report = if app.config.demo {
                app.kit.demo_report(&app.config.regions)
            } else {
                app.kit.scan(&app.config).await?
            };
            app.store.put("baseline", report).await
        }
        .await;
        finish(&app.scan, result).await;
    });
    Ok((StatusCode::ACCEPTED, ResponseJson(json!({"running":true}))))
}

async fn finish(job: &Mutex<Job>, result: anyhow::Result<()>) {
    let mut job = job.lock().await;
    job.running = false;
    job.finished_at = Some(now());
    job.error = result.err().map(|error| {
        tracing::warn!(%error, "background job failed");
        error.to_string()
    });
}

async fn audit(
    State(app): State<Shared>,
    ResponseJson(mut query): ResponseJson<AuditRequest>,
) -> Result<Response, ApiError> {
    let parse = |value: &str| {
        NaiveDate::parse_from_str(value, "%Y-%m-%d")
            .map_err(|_| ApiError::invalid("请选择有效的 UTC 日期"))
    };
    let start = parse(&query.from)?;
    let end = parse(&query.to)?;
    let today = Utc::now().date_naive();
    if start > end
        || end > today
        || (end - start).num_days() > 89
        || start.year_ce().1 < 2000
        || start.to_string().starts_with('-')
    {
        return Err(ApiError::invalid(
            "UTC 日期范围需为过去 1 至 90 天，结束日期不能晚于今天",
        ));
    }
    query.event_name = query.event_name.trim().into();
    query.account = query.account.trim().into();
    query.region = query.region.trim().into();
    if query.event_name.len() > 100
        || !query
            .event_name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || [b'_', b'-', b'.'].contains(&c))
    {
        return Err(ApiError::invalid("CloudTrail 操作名格式无效"));
    }
    if !query.account.is_empty()
        && (query.account.len() != 12 || !query.account.bytes().all(|c| c.is_ascii_digit()))
    {
        return Err(ApiError::invalid("AWS 账户需为 12 位数字"));
    }
    if !query.region.is_empty() && !valid_region(&query.region) {
        return Err(ApiError::invalid("AWS 区域格式无效"));
    }
    if !matches!(query.mode.as_str(), "history" | "athena") {
        return Err(ApiError::invalid("不支持的审计方式"));
    }
    if query.mode == "history" && (today - start).num_days() >= 90 {
        return Err(ApiError::invalid("CloudTrail 事件历史限最近 90 天"));
    }
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    if query.mode == "athena" {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let task = if app.config.demo {
            AthenaTask::Demo {
                query,
                from: start,
                to: end,
                limit,
            }
        } else {
            let config = app
                .config
                .athena
                .as_ref()
                .ok_or_else(|| ApiError::invalid("请配置 Athena 数据库、表和工作组"))?;
            let mut input = athena_query(config, &query, start, end, limit);
            // Replaying a submission after a restart returns the same Athena query ID.
            input["ClientRequestToken"] = json!(id);
            AthenaTask::Aws {
                region: config.region.clone(),
                input,
                limit,
            }
        };
        let job = app
            .store
            .enqueue_athena_job(AthenaJobRecord::new(id, task), app.config.retention_days)
            .await?
            .ok_or_else(|| ApiError::busy("Athena 查询队列已满，请稍后重试。"))?;
        return Ok((StatusCode::ACCEPTED, ResponseJson(job)).into_response());
    }
    let _permit = app
        .audit_slots
        .try_acquire()
        .map_err(|_| ApiError::busy("审计查询已达到并发上限，请稍后重试。"))?;
    let result: AuditResult = if app.config.demo {
        app.store.demo_audit(query, start, end, limit).await?
    } else {
        let start = start.and_hms_opt(0, 0, 0).unwrap().and_utc();
        let end = end
            .succ_opt()
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .min(Utc::now());
        app.aws
            .history_audit(&app.config, &query, start, end, limit)
            .await
            .map_err(ApiError::aws)?
    };
    Ok(ResponseJson(result).into_response())
}

async fn athena_job(State(app): State<Shared>, RoutePath(id): RoutePath<String>) -> Api<AthenaJob> {
    app.store
        .athena_job(id)
        .await?
        .map(ResponseJson)
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                "Athena 查询任务不存在或已过期。".into(),
            )
        })
}

fn private_directory(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path)?;
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "security_monitor=info".into()),
        )
        .init();
    let config = Config::load()?;
    let kit = Kit::load().context("无法读取安全检查工具包")?;
    let data_dir = config
        .data_dir
        .join(if config.demo { "demo" } else { "aws" });
    private_directory(&data_dir)?;
    let store = Store::open(data_dir.join("monitor.sqlite3")).await?;
    if config.demo && store.get("baseline").await?.is_none() {
        store.ingest(demo::events()?).await?;
        store
            .put("baseline", kit.demo_report(&config.regions))
            .await?;
        store.put("sync", demo::sync()).await?;
    }
    let app = Arc::new(App {
        aws: Arc::new(Aws::new(config.profile.clone())),
        config,
        store,
        kit,
        sync: Mutex::new(Job::default()),
        scan: Mutex::new(Job::default()),
        queues: Arc::new(Mutex::new(BTreeMap::new())),
        audit_slots: Semaphore::new(2),
    });
    for _ in 0..MAX_ACTIVE {
        tokio::spawn(athena_jobs::worker(app.store.clone(), app.aws.clone()));
    }
    if !app.config.demo {
        for url in &app.config.queues {
            tokio::spawn(queue_worker(
                app.aws.clone(),
                app.store.clone(),
                url.clone(),
                app.queues.clone(),
            ));
        }
        let worker = app.clone();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(worker.config.refresh_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let _ = start_sync(State(worker.clone())).await;
            }
        });
    }
    let api = Router::new()
        .route("/overview", get(overview))
        .route("/events", get(events))
        .route("/events/{id}/status", patch(event_status))
        .route("/integrations", get(integrations))
        .route("/sync", post(start_sync))
        .route("/audit", post(audit))
        .route("/audit/jobs/{id}", get(athena_job))
        .route(
            "/iam/credential-report",
            get(credential_report).post(generate_credential_report),
        )
        .route("/iam/credential-report/access-keys", get(access_keys))
        .route("/baseline", get(baseline))
        .route("/baseline/scan", post(start_scan))
        .route("/baseline/results", get(baseline_results))
        .route("/baseline/report", get(baseline_report))
        .fallback(|| async { ApiError(StatusCode::NOT_FOUND, "API 路径不存在".into()) })
        .route_layer(middleware::from_fn_with_state(app.clone(), require_token))
        .route(
            "/health",
            get(|| async { ResponseJson(json!({"ok":true})) }),
        );
    let web_dir = &app.config.web_dir;
    let router = Router::new()
        .nest("/api", api)
        .with_state(app.clone())
        .fallback_service(
            ServeDir::new(web_dir).not_found_service(ServeFile::new(web_dir.join("index.html"))),
        );
    let listener = tokio::net::TcpListener::bind(app.config.bind).await?;
    tracing::info!(address=%listener.local_addr()?, demo=app.config.demo, "security monitor listening");
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

use chrono::Datelike;
