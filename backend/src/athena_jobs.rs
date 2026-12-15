use crate::{
    aws::Aws,
    model::{AuditRequest, AuditResult, Json, now, text},
    store::Store,
};
use anyhow::{Context, Result, bail};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};

pub const MAX_ACTIVE: usize = 2;
pub const MAX_PENDING: usize = 50;
pub const LEASE_SECONDS: i64 = 45;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JobStatus {
    Queued,
    Running,
    Fetching,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

#[derive(Serialize, Deserialize)]
pub struct AthenaJob {
    pub id: String,
    pub status: JobStatus,
    pub created_at: String,
    pub updated_at: String,
    pub query_id: Option<String>,
    pub result: Option<AuditResult>,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub enum AthenaTask {
    Aws {
        region: String,
        input: Json,
        limit: usize,
    },
    Demo {
        query: AuditRequest,
        from: NaiveDate,
        to: NaiveDate,
        limit: usize,
    },
}

#[derive(Serialize, Deserialize)]
pub struct AthenaJobRecord {
    pub view: AthenaJob,
    task: AthenaTask,
    errors: u32,
    scanned_bytes: Option<u64>,
}

impl AthenaJobRecord {
    pub fn new(id: String, task: AthenaTask) -> Self {
        let created_at = now();
        Self {
            view: AthenaJob {
                id,
                status: JobStatus::Queued,
                updated_at: created_at.clone(),
                created_at,
                query_id: None,
                result: None,
                error: None,
            },
            task,
            errors: 0,
            scanned_bytes: None,
        }
    }

    async fn advance(&mut self, store: &Store, aws: &Aws) -> Result<i64> {
        let view = &mut self.view;
        match &self.task {
            AthenaTask::Demo {
                query,
                from,
                to,
                limit,
            } => {
                if view.status == JobStatus::Queued {
                    view.status = JobStatus::Running;
                    return Ok(2);
                }
                view.result = Some(store.demo_audit(query.clone(), *from, *to, *limit).await?);
                view.status = JobStatus::Succeeded;
                Ok(0)
            }
            AthenaTask::Aws {
                region,
                input,
                limit,
            } => {
                let Some(query_id) = &view.query_id else {
                    view.query_id = Some(aws.start_athena_query(region, input.clone()).await?);
                    return Ok(2);
                };
                if view.status == JobStatus::Fetching {
                    view.result = Some(
                        aws.athena_results(region, query_id, *limit, self.scanned_bytes)
                            .await?,
                    );
                    view.status = JobStatus::Succeeded;
                    return Ok(0);
                }
                let response = aws.athena_query_execution(region, query_id).await?;
                let execution = &response["QueryExecution"];
                let status = &execution["Status"];
                view.status = match status["State"].as_str() {
                    Some("QUEUED") => JobStatus::Queued,
                    Some("RUNNING") => JobStatus::Running,
                    Some("SUCCEEDED") => {
                        self.scanned_bytes = execution["Statistics"]["DataScannedInBytes"].as_u64();
                        view.status = JobStatus::Fetching;
                        return Ok(0);
                    }
                    Some("CANCELLED") => JobStatus::Cancelled,
                    Some("FAILED") => JobStatus::Failed,
                    _ => bail!("Athena 返回未知查询状态 ({query_id})"),
                };
                if view.status.terminal() {
                    let reason = text(status, "StateChangeReason");
                    view.error = Some(if reason.is_empty() {
                        "Athena 已结束查询，请查看查询 ID。".into()
                    } else {
                        reason
                    });
                }
                Ok(5)
            }
        }
    }
}

pub async fn worker(store: Store, aws: Arc<Aws>) {
    loop {
        let (mut record, lease) = match store.claim_athena_job().await {
            Ok(Some(job)) => job,
            Ok(None) => {
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            Err(error) => {
                tracing::warn!(%error, "无法读取 Athena 查询任务");
                sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let outcome = timeout(
            Duration::from_secs((LEASE_SECONDS - 5) as u64),
            record.advance(&store, &aws),
        )
        .await
        .context("Athena 状态请求超时")
        .and_then(|result| result);
        let delay = match outcome {
            Ok(delay) => {
                record.errors = 0;
                if !matches!(record.view.status, JobStatus::Failed | JobStatus::Cancelled) {
                    record.view.error = None;
                }
                delay
            }
            Err(error) => {
                record.errors += 1;
                let message = error.to_string();
                let permanent = [
                    "AccessDenied",
                    "InvalidRequest",
                    "NoCredentials",
                    "ParamValidation",
                ]
                .iter()
                .any(|code| message.contains(code));
                if permanent || record.errors >= 8 {
                    record.view.status = JobStatus::Failed;
                }
                record.view.error = Some(message);
                (1_i64 << record.errors.min(5)).min(30)
            }
        };
        record.view.updated_at = now();
        if let Err(error) = store.save_athena_job(record, lease, delay).await {
            tracing::warn!(%error, "无法更新 Athena 查询任务，将重试");
        }
    }
}
