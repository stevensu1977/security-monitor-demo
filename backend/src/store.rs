use crate::{
    athena_jobs::{AthenaJob, AthenaJobRecord, LEASE_SECONDS, MAX_ACTIVE, MAX_PENDING},
    model::{AuditRequest, AuditResult, AuditRow, Event, Json, timestamp},
};
use anyhow::{Context, Result};
use chrono::{Days, Duration, NaiveDate, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Duration as StdDuration};

#[derive(Clone)]
pub struct Store(PathBuf);

#[derive(Deserialize, Default)]
pub struct EventFilter {
    pub source: Option<String>,
    pub channel: Option<String>,
    pub severity: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
    pub days: Option<i64>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Serialize)]
pub struct EventPage {
    pub items: Vec<Event>,
    pub total: u64,
}

#[derive(Serialize)]
pub struct Trend {
    pub date: String,
    pub cloudtrail: u64,
    pub guardduty: u64,
    pub securityhub: u64,
}

#[derive(Serialize)]
pub struct Overview {
    pub days: i64,
    pub alerts: u64,
    pub high: u64,
    pub medium: u64,
    pub audit_events: u64,
    pub trend: Vec<Trend>,
    pub recent_filter: OverviewFilter,
    pub recent: Vec<Event>,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverviewFilter {
    #[default]
    All,
    Alerts,
    High,
    Medium,
    #[serde(rename = "cloudtrail")]
    CloudTrail,
}

impl OverviewFilter {
    fn condition(self) -> &'static str {
        match self {
            Self::All => "1",
            Self::Alerts => "status IN ('OPEN', 'ACKNOWLEDGED')",
            Self::High => "severity IN ('HIGH', 'CRITICAL') AND status IN ('OPEN', 'ACKNOWLEDGED')",
            Self::Medium => "severity = 'MEDIUM' AND status IN ('OPEN', 'ACKNOWLEDGED')",
            Self::CloudTrail => "source = 'cloudtrail'",
        }
    }
}

const EVENT_UPSERT: &str = "INSERT INTO events (id, source, severity, status, updated_at, payload)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6)
    ON CONFLICT(id) DO UPDATE SET
        severity=CASE WHEN excluded.updated_at > events.updated_at THEN excluded.severity ELSE events.severity END,
        status=CASE
            WHEN excluded.updated_at <= events.updated_at THEN events.status
            WHEN events.source='guardduty' AND events.status='RESOLVED' THEN 'OPEN'
            WHEN events.source='securityhub' AND (
                excluded.status IN ('RESOLVED', 'RECORDED')
                OR json_extract(events.payload, '$.status') IN ('RESOLVED', 'RECORDED')
                OR events.status = json_extract(events.payload, '$.status')
            ) THEN excluded.status
            ELSE events.status END,
        updated_at=max(excluded.updated_at, events.updated_at),
        payload=json_set(
            CASE WHEN excluded.updated_at > events.updated_at THEN excluded.payload ELSE events.payload END,
            '$.channel',
            CASE WHEN json_extract(events.payload, '$.channel') = 'EventBridge' THEN 'EventBridge'
                ELSE json_extract(excluded.payload, '$.channel') END)
    WHERE excluded.updated_at > events.updated_at
        OR (json_extract(excluded.payload, '$.channel') = 'EventBridge'
            AND json_extract(events.payload, '$.channel') != 'EventBridge')";

fn event(row: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    let payload: String = row.get(0)?;
    let mut event: Event = serde_json::from_str(&payload).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })?;
    event.status = row.get(1)?;
    Ok(event)
}

impl Store {
    pub async fn open(path: PathBuf) -> Result<Self> {
        let store = Self(path);
        store
            .run(|db| {
                db.execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY, source TEXT NOT NULL, severity TEXT NOT NULL,
                    status TEXT NOT NULL, updated_at TEXT NOT NULL, payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_time ON events (updated_at DESC);
                CREATE TABLE IF NOT EXISTS snapshots (name TEXT PRIMARY KEY, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS athena_jobs (
                    id TEXT PRIMARY KEY, created_at TEXT NOT NULL, ready_at INTEGER NOT NULL,
                    started INTEGER NOT NULL DEFAULT 0, finished_at INTEGER, payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS athena_pending ON athena_jobs (started, ready_at)
                    WHERE finished_at IS NULL;
            ",
                )?;
                Ok(())
            })
            .await?;
        Ok(store)
    }

    async fn run<T: Send + 'static>(
        &self,
        body: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let path = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let mut db = Connection::open(path)?;
            db.busy_timeout(StdDuration::from_secs(5))?;
            body(&mut db)
        })
        .await
        .context("SQLite worker stopped")?
    }

    pub async fn ingest(&self, events: Vec<Event>) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        self.run(move |db| {
            let tx = db.transaction()?;
            {
                let mut insert = tx.prepare(EVENT_UPSERT)?;
                for event in events {
                    insert.execute(params![
                        event.id,
                        event.source,
                        event.severity,
                        event.status,
                        event.updated_at,
                        serde_json::to_string(&event)?
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn events(&self, filter: EventFilter) -> Result<EventPage> {
        self.run(move |db| {
            let since = timestamp(Utc::now() - Duration::days(filter.days.unwrap_or(90).clamp(1, 730)));
            let search = filter.search.as_deref().unwrap_or_default();
            let search = search.trim().to_lowercase();
            let search = search.chars().take(100).collect::<String>();
            let limit = filter.limit.unwrap_or(30).clamp(1, 100);
            let offset = filter.offset.unwrap_or_default();
            let conditions = "WHERE updated_at >= ?1 AND (?2 IS NULL OR source = ?2)
                AND (?3 IS NULL OR severity = ?3) AND (?4 IS NULL OR status = ?4)
                AND (?5 = '' OR instr(lower(payload), ?5) > 0)
                AND (?6 IS NULL OR json_extract(payload, '$.channel') = ?6)";
            let matches = params![since, filter.source, filter.severity, filter.status, search, filter.channel];
            let total = db.query_row(&format!("SELECT count(*) FROM events {conditions}"), matches, |row| row.get(0))?;
            let mut statement = db.prepare(&format!("SELECT payload, status FROM events {conditions} ORDER BY updated_at DESC, id LIMIT ?7 OFFSET ?8"))?;
            let items = statement.query_map(params![since, filter.source, filter.severity, filter.status, search, filter.channel, limit, offset], event)?.collect::<rusqlite::Result<_>>()?;
            Ok(EventPage { items, total })
        }).await
    }

    pub async fn set_status(&self, id: String, status: String) -> Result<bool> {
        self.run(move |db| {
            Ok(db.execute(
                "UPDATE events SET status=?1 WHERE id=?2 AND severity <> 'INFO'",
                params![status, id],
            )? == 1)
        })
        .await
    }

    pub async fn overview(&self, days: i64, recent_filter: OverviewFilter) -> Result<Overview> {
        self.run(move |db| {
            let db = db.transaction()?;
            let days = days.clamp(1, 30);
            let now = Utc::now();
            let today = now.date_naive();
            let start_day = today - Days::new(days as u64 - 1);
            let (since, group, mut trend) = if days == 1 {
                let start = now - Duration::hours(23);
                let hour = |t: chrono::DateTime<Utc>| t.format("%Y-%m-%dT%H:00Z").to_string();
                let trend = (0..24)
                    .map(|offset| Trend {
                        date: hour(start + Duration::hours(offset)),
                        cloudtrail: 0,
                        guardduty: 0,
                        securityhub: 0,
                    })
                    .collect::<Vec<_>>();
                (
                    start.format("%Y-%m-%dT%H:00:00.000Z").to_string(),
                    "substr(updated_at, 1, 13) || ':00Z'",
                    trend,
                )
            } else {
                let trend = (0..days as u64)
                    .map(|i| Trend {
                        date: (start_day + Days::new(i)).to_string(),
                        cloudtrail: 0,
                        guardduty: 0,
                        securityhub: 0,
                    })
                    .collect::<Vec<_>>();
                (
                    timestamp(start_day.and_hms_opt(0, 0, 0).unwrap().and_utc()),
                    "substr(updated_at, 1, 10)",
                    trend,
                )
            };
            let counts_sql = format!(
                "SELECT
                    count(CASE WHEN {} THEN 1 END),
                    count(CASE WHEN {} THEN 1 END),
                    count(CASE WHEN {} THEN 1 END),
                    count(CASE WHEN {} THEN 1 END)
                 FROM events WHERE updated_at >= ?1",
                OverviewFilter::Alerts.condition(),
                OverviewFilter::High.condition(),
                OverviewFilter::Medium.condition(),
                OverviewFilter::CloudTrail.condition(),
            );
            let (alerts, high, medium, audit_events) =
                db.query_row(&counts_sql, [&since], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?;
            let mut statement = db.prepare(&format!(
                "SELECT {group}, source, count(*) FROM events WHERE updated_at >= ?1 GROUP BY 1, 2"
            ))?;
            let mut groups = statement.query([&since])?;
            while let Some(group) = groups.next()? {
                let date: String = group.get(0)?;
                let source: String = group.get(1)?;
                if let Some(point) = trend.iter_mut().find(|item| item.date == date) {
                    match source.as_str() {
                        "cloudtrail" => point.cloudtrail = group.get(2)?,
                        "guardduty" => point.guardduty = group.get(2)?,
                        "securityhub" => point.securityhub = group.get(2)?,
                        _ => {}
                    }
                }
            }
            let mut statement = db.prepare(&format!(
                "SELECT payload, status FROM events WHERE updated_at >= ?1 AND ({})
                 ORDER BY updated_at DESC, id LIMIT 6",
                recent_filter.condition(),
            ))?;
            let recent = statement
                .query_map([since], event)?
                .collect::<rusqlite::Result<_>>()?;
            Ok(Overview {
                days,
                alerts,
                high,
                medium,
                audit_events,
                trend,
                recent_filter,
                recent,
            })
        })
        .await
    }

    pub async fn demo_audit(
        &self,
        query: AuditRequest,
        start: NaiveDate,
        end: NaiveDate,
        limit: usize,
    ) -> Result<AuditResult> {
        self.run(move |db| {
            let mut statement = db.prepare(
                "SELECT payload, status FROM events WHERE source='cloudtrail'
                    AND substr(updated_at, 1, 10) >= ?1 AND substr(updated_at, 1, 10) <= ?2
                    AND (?3 = '' OR json_extract(payload, '$.title') = ?3)
                    AND (?4 = '' OR json_extract(payload, '$.account') = ?4)
                    AND (?5 = '' OR json_extract(payload, '$.region') = ?5)
                    AND (?6 = 0 OR json_extract(payload, '$.error_code') <> '')
                ORDER BY updated_at DESC, id LIMIT ?7",
            )?;
            let mut rows = statement
                .query_map(
                    params![
                        start.to_string(),
                        end.to_string(),
                        query.event_name,
                        query.account,
                        query.region,
                        query.errors_only,
                        limit + 1
                    ],
                    event,
                )?
                .map(|result| result.map(AuditRow::from))
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let truncated = rows.len() > limit;
            rows.truncate(limit);
            Ok(AuditResult {
                rows,
                truncated,
                scanned_bytes: None,
                query_id: None,
                warnings: vec![],
            })
        })
        .await
    }

    pub async fn get(&self, name: &'static str) -> Result<Option<Json>> {
        self.run(move |db| {
            let result: Option<String> = db
                .query_row(
                    "SELECT payload FROM snapshots WHERE name=?1",
                    [name],
                    |row| row.get(0),
                )
                .optional()?;
            result
                .map(|json| serde_json::from_str(&json).map_err(Into::into))
                .transpose()
        })
        .await
    }

    pub async fn put(&self, name: &'static str, payload: Json) -> Result<()> {
        self.run(move |db| {
            db.execute("INSERT INTO snapshots (name, payload) VALUES (?1, ?2) ON CONFLICT(name) DO UPDATE SET payload=excluded.payload", params![name, serde_json::to_string(&payload)?])?;
            Ok(())
        }).await
    }

    pub async fn enqueue_athena_job(
        &self,
        job: AthenaJobRecord,
        retention_days: i64,
    ) -> Result<Option<AthenaJob>> {
        self.run(move |db| {
            let now = Utc::now().timestamp();
            let tx = db.transaction()?;
            tx.execute(
                "DELETE FROM athena_jobs WHERE finished_at < ?1",
                [now - retention_days * 86_400],
            )?;
            let accepted = tx.execute(
                "INSERT INTO athena_jobs (id, created_at, ready_at, payload)
                 SELECT ?1, ?2, ?3, ?4
                 WHERE (SELECT count(*) FROM athena_jobs WHERE finished_at IS NULL) < ?5",
                params![
                    job.view.id,
                    job.view.created_at,
                    now,
                    serde_json::to_string(&job)?,
                    MAX_PENDING
                ],
            )?;
            tx.commit()?;
            Ok((accepted == 1).then_some(job.view))
        })
        .await
    }

    pub async fn athena_job(&self, id: String) -> Result<Option<AthenaJob>> {
        self.run(move |db| {
            let payload: Option<String> = db
                .query_row("SELECT payload FROM athena_jobs WHERE id=?1", [id], |row| {
                    row.get(0)
                })
                .optional()?;
            payload
                .map(|value| Ok(serde_json::from_str::<AthenaJobRecord>(&value)?.view))
                .transpose()
        })
        .await
    }

    pub async fn claim_athena_job(&self) -> Result<Option<(AthenaJobRecord, i64)>> {
        self.run(|db| {
            let now = Utc::now().timestamp();
            let lease = now + LEASE_SECONDS;
            let payload: Option<String> = db.query_row(
                "UPDATE athena_jobs SET started=1, ready_at=?2
                 WHERE id=(
                     SELECT id FROM athena_jobs WHERE finished_at IS NULL AND ready_at<=?1
                     AND (started=1 OR
                          (SELECT count(*) FROM athena_jobs WHERE finished_at IS NULL AND started=1) < ?3)
                     ORDER BY started DESC, created_at, id LIMIT 1
                 )
                 RETURNING payload",
                params![now, lease, MAX_ACTIVE],
                |row| row.get(0)
            ).optional()?;
            payload.map(|value| Ok((serde_json::from_str(&value)?, lease))).transpose()
        }).await
    }

    pub async fn save_athena_job(
        &self,
        job: AthenaJobRecord,
        lease: i64,
        delay: i64,
    ) -> Result<()> {
        self.run(move |db| {
            let now = Utc::now().timestamp();
            let finished = job.view.status.terminal().then_some(now);
            db.execute(
                "UPDATE athena_jobs SET ready_at=?1, finished_at=?2, payload=?3
                 WHERE id=?4 AND ready_at=?5",
                params![
                    now + delay,
                    finished,
                    serde_json::to_string(&job)?,
                    job.view.id,
                    lease
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn prune(&self, days: i64) -> Result<()> {
        let since = Utc::now() - Duration::days(days);
        self.run(move |db| {
            let tx = db.transaction()?;
            tx.execute(
                "DELETE FROM events WHERE updated_at < ?1",
                [timestamp(since)],
            )?;
            tx.execute(
                "DELETE FROM athena_jobs WHERE finished_at < ?1",
                [since.timestamp()],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::athena_jobs::{AthenaTask, JobStatus};
    use crate::model::guardduty;
    use serde_json::json;

    #[tokio::test]
    async fn overview_filters_before_limiting_recent_events() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(temp.path().join("test.sqlite3")).await.unwrap();
        let now = Utc::now();
        let finding = |id: &str, age, severity| {
            guardduty(
                &json!({
                    "id": id, "accountId": "123456789012", "region": "us-east-1",
                    "title": id, "updatedAt": timestamp(now - age), "severity": severity,
                }),
                &Json::Null,
                "GuardDuty API",
            )
            .unwrap()
        };
        let medium = finding("medium", Duration::minutes(20), 5);
        let resolved = finding("resolved", Duration::minutes(10), 5);
        let mut events = vec![
            medium.clone(),
            resolved.clone(),
            finding("outside-day", Duration::days(2), 5),
        ];
        for index in 0..6 {
            events.push(finding(
                &format!("high-{index}"),
                Duration::minutes(index),
                8,
            ));
        }
        store.ingest(events).await.unwrap();
        assert!(
            store
                .set_status(resolved.id, "RESOLVED".into())
                .await
                .unwrap()
        );
        let all = store.overview(1, OverviewFilter::All).await.unwrap();
        assert_eq!(all.recent.len(), 6);
        assert!(all.recent.iter().all(|event| event.severity == "HIGH"));
        let filtered = store.overview(1, OverviewFilter::Medium).await.unwrap();
        assert_eq!(filtered.medium, 1);
        assert_eq!(filtered.high, all.high);
        assert_eq!(filtered.recent.len(), 1);
        assert_eq!(filtered.recent[0].id, medium.id);
        let week = store.overview(7, OverviewFilter::Medium).await.unwrap();
        assert_eq!(week.medium, 2);
        assert_eq!(week.recent.len(), 2);
    }

    #[tokio::test]
    async fn athena_queue_preserves_query_identity_across_restart() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("jobs.sqlite3");
        let store = Store::open(path.clone()).await.unwrap();
        for id in ["first", "second", "third"] {
            let task = AthenaTask::Aws {
                region: "us-east-1".into(),
                input: json!({}),
                limit: 10,
            };
            store
                .enqueue_athena_job(AthenaJobRecord::new(id.into(), task), 90)
                .await
                .unwrap()
                .unwrap();
        }
        let (mut first, first_lease) = store.claim_athena_job().await.unwrap().unwrap();
        let (second, second_lease) = store.claim_athena_job().await.unwrap().unwrap();
        assert!(store.claim_athena_job().await.unwrap().is_none());
        let id = first.view.id.clone();
        first.view.query_id = Some("aws-query".into());
        first.view.status = JobStatus::Running;
        store.save_athena_job(first, first_lease, 0).await.unwrap();
        drop(store);

        let store = Store::open(path).await.unwrap();
        let (mut resumed, lease) = store.claim_athena_job().await.unwrap().unwrap();
        assert_eq!(resumed.view.id, id);
        assert_eq!(resumed.view.query_id.as_deref(), Some("aws-query"));
        resumed.view.status = JobStatus::Succeeded;
        store.save_athena_job(resumed, lease, 0).await.unwrap();
        let (third, _) = store.claim_athena_job().await.unwrap().unwrap();
        assert_ne!(third.view.id, id);
        assert_ne!(third.view.id, second.view.id);
        store
            .save_athena_job(second, second_lease, 5)
            .await
            .unwrap();
        assert!(matches!(
            store.athena_job(id).await.unwrap().unwrap().status,
            JobStatus::Succeeded
        ));
    }

    #[tokio::test]
    async fn retries_and_out_of_order_findings_preserve_the_latest_state() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(temp.path().join("test.sqlite3")).await.unwrap();
        let first = Utc::now() - Duration::minutes(5);
        let detail = |updated, count| {
            json!({
                "id": "finding-1", "accountId": "123456789012", "region": "us-east-1", "title": "Example finding",
                "createdAt": timestamp(first), "updatedAt": timestamp(updated), "severity": 8.0,
                "service": { "count": count, "archived": false },
            })
        };
        let older = guardduty(&detail(first, 1), &Json::Null, "EventBridge").unwrap();
        let newer = guardduty(
            &detail(first + Duration::minutes(1), 2),
            &Json::Null,
            "GuardDuty API",
        )
        .unwrap();
        let mut periodic = older.clone();
        periodic.channel = "GuardDuty API".into();
        store.ingest(vec![periodic]).await.unwrap();
        assert!(
            store
                .set_status(older.id.clone(), "RESOLVED".into())
                .await
                .unwrap()
        );
        store.ingest(vec![older.clone()]).await.unwrap();
        let page = store
            .events(EventFilter {
                channel: Some("EventBridge".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.items[0].status, "RESOLVED");
        store.ingest(vec![newer, older]).await.unwrap();
        let page = store.events(EventFilter::default()).await.unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.items[0].status, "OPEN");
        assert_eq!(page.items[0].evidence["count"], 2);
        assert_eq!(page.items[0].channel, "EventBridge");
    }
}
