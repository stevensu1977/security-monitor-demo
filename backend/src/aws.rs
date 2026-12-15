use crate::{
    config::{AthenaConfig, Config, queue_region},
    credential_report::{AccessKey, CredentialReport},
    model::{
        AuditRequest, AuditResult, AuditRow, Event, Json, cloudtrail, from_eventbridge, guardduty,
        now, security_hub, text, timestamp,
    },
    store::Store,
};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde_json::json;
use std::{sync::Arc, time::Duration as StdDuration};
use tokio::{
    process::Command,
    sync::{Mutex, Semaphore},
    time::{Instant, sleep, timeout},
};

pub struct Aws {
    profile: Option<String>,
    lookup_gate: Mutex<Instant>,
    processes: Semaphore,
}

fn array<'a>(payload: &'a Json, key: &str) -> &'a [Json] {
    payload[key]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn next_token(payload: &Json) -> Option<&str> {
    payload["NextToken"]
        .as_str()
        .filter(|token| !token.is_empty())
}

impl Aws {
    pub fn new(profile: Option<String>) -> Self {
        Self {
            profile,
            lookup_gate: Mutex::new(Instant::now()),
            processes: Semaphore::new(8),
        }
    }

    async fn run(&self, region: &str, service: &str, operation: &str, input: Json) -> Result<Json> {
        let _permit = self.processes.acquire().await?;
        let mut command = Command::new("aws");
        command
            .kill_on_drop(true)
            .env("AWS_PAGER", "")
            .env("AWS_RETRY_MODE", "standard")
            .env("AWS_MAX_ATTEMPTS", "3")
            .args([
                service,
                operation,
                "--region",
                region,
                "--output",
                "json",
                "--no-cli-pager",
                "--no-cli-auto-prompt",
                "--no-paginate",
                "--cli-connect-timeout",
                "6",
                "--cli-read-timeout",
                "27",
                "--cli-input-json",
            ])
            .arg(input.to_string());
        if let Some(profile) = &self.profile {
            command.args(["--profile", profile]);
        }
        let output = timeout(StdDuration::from_secs(90), command.output())
            .await
            .with_context(|| format!("{service}.{operation} 请求超时"))?
            .context("无法启动 AWS CLI v2")?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            let message = error
                .lines()
                .find(|line| {
                    line.contains("[ERROR]")
                        || line.starts_with("An error occurred")
                        || line.contains("Unable to locate credentials")
                })
                .unwrap_or("AWS CLI 请求失败")
                .chars()
                .take(320)
                .collect::<String>();
            bail!("{service}.{operation}: {message}");
        }
        if output.stdout.is_empty() {
            return Ok(Json::Null);
        }
        serde_json::from_slice(&output.stdout).context("AWS CLI 输出无法解析")
    }

    async fn account(&self, region: &str) -> Result<String> {
        let identity = self
            .run(region, "sts", "get-caller-identity", json!({}))
            .await?;
        let account = text(&identity, "Account");
        ensure!(!account.is_empty(), "AWS 会话缺少账户 ID");
        Ok(account)
    }

    pub async fn credential_report(&self, region: &str) -> Result<CredentialReport> {
        match self
            .run(region, "iam", "get-credential-report", json!({}))
            .await
        {
            Ok(response) => CredentialReport::from_aws(&response),
            Err(error) => {
                let message = error.to_string();
                if message.contains("(ReportNotPresent)") {
                    Ok(CredentialReport::NotPresent)
                } else if message.contains("(ReportExpired)") {
                    Ok(CredentialReport::Expired)
                } else if message.contains("(ReportInProgress)") {
                    Ok(CredentialReport::InProgress)
                } else {
                    Err(error)
                }
            }
        }
    }

    pub async fn generate_credential_report(&self, region: &str) -> Result<()> {
        let response = self
            .run(region, "iam", "generate-credential-report", json!({}))
            .await?;
        ensure!(
            matches!(
                response["State"].as_str(),
                Some("STARTED" | "INPROGRESS" | "COMPLETE")
            ),
            "IAM 返回了未知的凭证报告生成状态"
        );
        Ok(())
    }

    pub async fn access_keys(&self, region: &str, user: &str) -> Result<Vec<AccessKey>> {
        let mut input = json!({"UserName": user});
        let mut keys = Vec::new();
        for _ in 0..10 {
            let response = self
                .run(region, "iam", "list-access-keys", input.clone())
                .await?;
            let metadata = response["AccessKeyMetadata"]
                .as_array()
                .context("IAM 未返回访问密钥清单")?;
            for value in metadata {
                keys.push(AccessKey::from_aws(value)?);
            }
            if response["IsTruncated"] != true {
                return Ok(keys);
            }
            let marker = response["Marker"]
                .as_str()
                .filter(|marker| !marker.is_empty() && input["Marker"] != *marker)
                .context("IAM 访问密钥清单缺少有效分页标记")?;
            input["Marker"] = json!(marker);
        }
        bail!("IAM 访问密钥清单超出分页上限")
    }

    async fn history(
        &self,
        region: &str,
        account: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        page_limit: usize,
        event_name: &str,
    ) -> Result<(Vec<Event>, bool, Vec<String>)> {
        let mut input =
            json!({"StartTime":from.to_rfc3339(), "EndTime":to.to_rfc3339(), "MaxResults":50});
        if !event_name.is_empty() {
            input["LookupAttributes"] =
                json!([{"AttributeKey":"EventName", "AttributeValue":event_name}]);
        }
        let mut events = Vec::new();
        let mut warnings = Vec::new();
        for page in 0..page_limit {
            let response = {
                let mut gate = self.lookup_gate.lock().await;
                tokio::time::sleep_until(*gate).await;
                *gate = Instant::now() + StdDuration::from_millis(550);
                self.run(region, "cloudtrail", "lookup-events", input.clone())
                    .await
            };
            let response = match response {
                Ok(response) => response,
                Err(error) if page > 0 => {
                    warnings.push(error.to_string());
                    return Ok((events, true, warnings));
                }
                Err(error) => return Err(error),
            };
            for lookup in array(&response, "Events") {
                let parsed = (|| {
                    let detail = serde_json::from_str(
                        lookup["CloudTrailEvent"]
                            .as_str()
                            .context("缺少 CloudTrailEvent")?,
                    )?;
                    let mut metadata = lookup.clone();
                    metadata["account"] = json!(account);
                    metadata["region"] = json!(region);
                    cloudtrail(&detail, &metadata, "CloudTrail API")
                })();
                match parsed {
                    Ok(event) => events.push(event),
                    Err(error) => {
                        let warning = format!("{region}: {error}");
                        if !warnings.contains(&warning) {
                            warnings.push(warning)
                        }
                    }
                }
            }
            let Some(token) = next_token(&response) else {
                return Ok((events, !warnings.is_empty(), warnings));
            };
            if input["NextToken"].as_str() == Some(token) {
                warnings.push(format!("{region} 的 CloudTrail 查询返回了重复分页令牌"));
                return Ok((events, true, warnings));
            }
            input["NextToken"] = json!(token);
        }
        warnings.push(format!(
            "{region} 的 CloudTrail 查询达到 {page_limit} 页上限，可缩小时间范围或按操作名查找。"
        ));
        Ok((events, true, warnings))
    }

    async fn findings(&self, region: &str, store: &Store) -> Result<(usize, Vec<String>)> {
        let response = self
            .run(
                region,
                "guardduty",
                "list-detectors",
                json!({"MaxResults":50}),
            )
            .await?;
        let detectors = array(&response, "DetectorIds");
        let mut warnings = Vec::new();
        let mut count = 0;
        if detectors.is_empty() {
            warnings.push(format!("{region} 未发现 GuardDuty detector"));
        }
        for detector in detectors {
            let mut request = json!({ "DetectorId":detector, "MaxResults":50,
                "FindingCriteria":{"Criterion":{"service.archived":{"Eq":["false"]}}},
                "SortCriteria":{"AttributeName":"updatedAt", "OrderBy":"DESC"} });
            for page in 0..20 {
                let ids = self
                    .run(region, "guardduty", "list-findings", request.clone())
                    .await?;
                let finding_ids = array(&ids, "FindingIds");
                if !finding_ids.is_empty() {
                    let found = self
                        .run(
                            region,
                            "guardduty",
                            "get-findings",
                            json!({"DetectorId":detector, "FindingIds":finding_ids}),
                        )
                        .await?;
                    let mut events = Vec::new();
                    for finding in array(&found, "Findings") {
                        match guardduty(finding, &Json::Null, "GuardDuty API") {
                            Ok(event) => events.push(event),
                            Err(error) => {
                                let warning = format!("{region}: {error}");
                                if !warnings.contains(&warning) {
                                    warnings.push(warning)
                                }
                            }
                        }
                    }
                    if array(&found, "Findings").len() != finding_ids.len() {
                        let warning =
                            format!("{region} GuardDuty API 未返回批次中全部发现的详细信息");
                        if !warnings.contains(&warning) {
                            warnings.push(warning)
                        }
                    }
                    count += events.len();
                    store.ingest(events).await?;
                }
                let Some(token) = next_token(&ids) else {
                    break;
                };
                if request["NextToken"].as_str() == Some(token) {
                    warnings.push(format!("{region} 的 GuardDuty 查询返回了重复分页令牌"));
                    break;
                }
                if page == 19 {
                    warnings.push(format!("{region} 的 GuardDuty 查询达到 1000 条上限"));
                }
                request["NextToken"] = json!(token);
            }
        }
        Ok((count, warnings))
    }

    async fn security_hub_findings(
        &self,
        region: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        store: &Store,
    ) -> Result<(usize, Vec<String>)> {
        const MAX_PAGES: usize = 30;
        let mut input = json!({
            "MaxResults": 100,
            "Filters": {"CompositeFilters": [{"DateFilters": [{
                "FieldName": "finding_info.modified_time_dt",
                "Filter": {"Start": timestamp(from), "End": timestamp(to)}
            }]}]},
            "SortCriteria": [{"Field": "finding_info.modified_time_dt", "SortOrder": "desc"}]
        });
        let mut count = 0;
        let mut warnings = Vec::new();
        for _ in 0..MAX_PAGES {
            let response = match self
                .run(region, "securityhub", "get-findings-v2", input.clone())
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    warnings.push(error.to_string());
                    return Ok((count, warnings));
                }
            };
            let mut events = Vec::new();
            let fallback = json!({"region": region});
            for finding in array(&response, "Findings") {
                match security_hub(finding, &fallback, "Security Hub API") {
                    Ok(event) => events.push(event),
                    Err(err) => {
                        let warning = format!("Security Hub: {err}");
                        if !warnings.contains(&warning) {
                            warnings.push(warning);
                        }
                    }
                }
            }
            count += events.len();
            store.ingest(events).await?;
            let Some(token) = next_token(&response) else {
                return Ok((count, warnings));
            };
            if input["NextToken"].as_str() == Some(token) {
                warnings.push("Security Hub 返回了重复分页令牌。".into());
                return Ok((count, warnings));
            }
            input["NextToken"] = json!(token);
        }
        warnings.push(format!("Security Hub 查询达到 {MAX_PAGES} 页上限。"));
        Ok((count, warnings))
    }

    pub async fn sync(&self, config: &Config, store: &Store, previous: &Json) -> Result<Json> {
        let end = Utc::now();
        let earliest = end - Duration::hours(24);
        let overlap = end - Duration::seconds(config.refresh_secs as i64 * 2 + 900);
        let start_from = |cursor: &Json| {
            cursor
                .as_str()
                .and_then(|value| value.parse::<DateTime<Utc>>().ok())
                .map(|last| (last - Duration::minutes(15)).min(overlap).max(earliest))
                .unwrap_or(earliest)
        };
        let start = start_from(&previous["to"]);
        let account = self.account(&config.regions[0]).await?;
        let mut scans = Vec::new();
        let mut trails = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for region in &config.regions {
            let cloudtrail = match self
                .history(region, &account, start, end, config.cloudtrail_pages, "")
                .await
            {
                Ok((events, truncated, warnings)) => {
                    let count = events.len();
                    store.ingest(events).await?;
                    json!({"count":count,"complete":!truncated,"warnings":warnings})
                }
                Err(error) => json!({"complete":false,"warnings":[error.to_string()]}),
            };
            let guardduty = match self.findings(region, store).await {
                Ok((count, warnings)) => {
                    json!({"count":count,"complete":warnings.is_empty(),"warnings":warnings})
                }
                Err(error) => json!({"complete":false,"warnings":[error.to_string()]}),
            };
            let mut trail_warnings = Vec::new();
            match self
                .run(
                    region,
                    "cloudtrail",
                    "describe-trails",
                    json!({"includeShadowTrails":true}),
                )
                .await
            {
                Ok(result) => {
                    for trail in array(&result, "trailList") {
                        let arn = text(trail, "TrailARN");
                        if arn.is_empty() || !seen.insert(arn.clone()) {
                            continue;
                        }
                        let home = text(trail, "HomeRegion");
                        let home = if home.is_empty() { region } else { &home };
                        let status = self
                            .run(home, "cloudtrail", "get-trail-status", json!({"Name":arn}))
                            .await;
                        let (logging, delivered_at, error) = match status {
                            Ok(status) => (
                                status["IsLogging"].as_bool(),
                                text(&status, "LatestDeliveryTime"),
                                text(&status, "LatestDeliveryError"),
                            ),
                            Err(error) => (None, String::new(), error.to_string()),
                        };
                        trails.push(json!({"name":trail["Name"],"arn":arn,"region":home,"bucket":trail["S3BucketName"],"multi_region":trail["IsMultiRegionTrail"],"logging":logging,"delivered_at":delivered_at,"error":error}));
                    }
                }
                Err(error) => trail_warnings.push(error.to_string()),
            }
            scans.push(json!({"region":region,"cloudtrail":cloudtrail,"guardduty":guardduty,"trail_warnings":trail_warnings}));
        }
        let mut hub_scans = Vec::new();
        for region in &config.security_hub_regions {
            let cursor = array(previous, "security_hub")
                .iter()
                .find(|scope| scope["region"].as_str() == Some(region))
                .map(|scope| &scope["cursor"])
                .unwrap_or(&Json::Null);
            let (count, warnings) = match self
                .security_hub_findings(region, start_from(cursor), end, store)
                .await
            {
                Ok((count, warnings)) => (Some(count), warnings),
                Err(error) => (None, vec![error.to_string()]),
            };
            let complete = warnings.is_empty();
            hub_scans.push(json!({
                "region": region, "count": count, "complete": complete, "warnings": warnings,
                "cursor": if complete { json!(timestamp(end)) } else { cursor.clone() },
            }));
        }
        store.prune(config.retention_days).await?;
        Ok(
            json!({"account":account,"finished_at":now(),"scopes":scans,"security_hub":hub_scans,"trails":trails,"from":start.to_rfc3339(),"to":end.to_rfc3339()}),
        )
    }

    pub async fn poll_queue(&self, url: &str, store: &Store) -> Result<(usize, usize)> {
        let region = queue_region(url).context("无效的 SQS URL")?;
        let response = self.run(region, "sqs", "receive-message", json!({"QueueUrl":url,"WaitTimeSeconds":20,"MaxNumberOfMessages":10,"VisibilityTimeout":120})).await?;
        let messages = array(&response, "Messages");
        let mut complete = Vec::new();
        let mut events = Vec::new();
        for (index, message) in messages.iter().enumerate() {
            let parsed = serde_json::from_str(&text(message, "Body"))
                .map_err(Into::into)
                .and_then(|body| from_eventbridge(&body));
            match parsed {
                Ok(findings) if message["ReceiptHandle"].is_string() => {
                    events.extend(findings);
                    complete.push(
                        json!({"Id":index.to_string(),"ReceiptHandle":message["ReceiptHandle"]}),
                    );
                }
                Ok(_) => tracing::warn!(region, "SQS message missing receipt handle"),
                Err(error) => {
                    tracing::warn!(region, %error, "EventBridge 消息保留给 SQS 重试或死信队列")
                }
            }
        }
        let accepted = complete.len();
        store.ingest(events).await?;
        if !complete.is_empty() {
            let result = self
                .run(
                    region,
                    "sqs",
                    "delete-message-batch",
                    json!({"QueueUrl":url,"Entries":complete}),
                )
                .await?;
            ensure!(
                array(&result, "Failed").is_empty(),
                "SQS 批量确认部分失败；消息将重试"
            );
        }
        Ok((accepted, messages.len() - accepted))
    }

    pub async fn history_audit(
        &self,
        config: &Config,
        query: &AuditRequest,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: usize,
    ) -> Result<AuditResult> {
        let account = self.account(&config.regions[0]).await?;
        if !query.account.is_empty() && query.account != account {
            bail!("CloudTrail 事件历史仅查询当前凭证的账户；集中日志请使用 Athena")
        }
        let regions: Vec<_> = config
            .regions
            .iter()
            .filter(|region| query.region.is_empty() || *region == &query.region)
            .collect();
        ensure!(!regions.is_empty(), "该区域未配置 CloudTrail 事件历史采集");
        let mut rows = Vec::new();
        let mut truncated = false;
        let mut warnings = Vec::new();
        let mut successes = 0;
        for region in regions {
            match self
                .history(
                    region,
                    &account,
                    start,
                    end,
                    config.cloudtrail_pages,
                    &query.event_name,
                )
                .await
            {
                Ok((events, limited, messages)) => {
                    successes += 1;
                    truncated |= limited;
                    warnings.extend(messages);
                    rows.extend(
                        events
                            .into_iter()
                            .filter(|event| !query.errors_only || !event.error_code.is_empty())
                            .map(AuditRow::from),
                    );
                }
                Err(error) => {
                    truncated = true;
                    warnings.push(format!("{region}: {error}"));
                }
            }
        }
        ensure!(successes > 0, "{}", warnings.join("；"));
        rows.sort_by(|a, b| b.time.cmp(&a.time).then(a.event_id.cmp(&b.event_id)));
        let mut seen = std::collections::HashSet::new();
        rows.retain(|r| seen.insert((r.account.clone(), r.region.clone(), r.event_id.clone())));
        truncated |= rows.len() > limit;
        rows.truncate(limit);
        Ok(AuditResult {
            rows,
            truncated,
            scanned_bytes: None,
            query_id: None,
            warnings,
        })
    }

    pub async fn start_athena_query(&self, region: &str, input: Json) -> Result<String> {
        let response = self
            .run(region, "athena", "start-query-execution", input)
            .await?;
        let query_id = text(&response, "QueryExecutionId");
        ensure!(!query_id.is_empty(), "Athena 未返回查询 ID");
        Ok(query_id)
    }

    pub async fn athena_query_execution(&self, region: &str, query_id: &str) -> Result<Json> {
        self.run(
            region,
            "athena",
            "get-query-execution",
            json!({"QueryExecutionId":query_id}),
        )
        .await
    }

    pub async fn athena_results(
        &self,
        region: &str,
        query_id: &str,
        limit: usize,
        scanned_bytes: Option<u64>,
    ) -> Result<AuditResult> {
        let page = json!({"QueryExecutionId":query_id,"MaxResults":limit+2});
        let result = self
            .run(region, "athena", "get-query-results", page)
            .await?;
        let rows = array(&result["ResultSet"], "Rows");
        let truncated = rows.len() > limit + 1 || next_token(&result).is_some();
        let rows = rows
            .iter()
            .skip(1)
            .take(limit)
            .map(|row| {
                let cells = array(row, "Data");
                let at = |i| {
                    cells
                        .get(i)
                        .map(|cell| text(cell, "VarCharValue"))
                        .unwrap_or_default()
                };
                AuditRow {
                    time: at(0),
                    event_name: at(1),
                    service: at(2),
                    account: at(3),
                    region: at(4),
                    actor: at(5),
                    ip: at(6),
                    error_code: at(7),
                    event_id: at(8),
                }
            })
            .collect();
        Ok(AuditResult {
            rows,
            truncated,
            scanned_bytes,
            query_id: Some(query_id.into()),
            warnings: vec![],
        })
    }
}

pub fn athena_query(
    config: &AthenaConfig,
    request: &AuditRequest,
    from: NaiveDate,
    to: NaiveDate,
    limit: usize,
) -> Json {
    let quote = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let mut query = format!(
        "SELECT eventtime, eventname, eventsource, recipientaccountid, awsregion, coalesce(useridentity.arn, useridentity.principalid), sourceipaddress, errorcode, eventid FROM \"{}\".\"{}\" WHERE eventtime >= ? AND eventtime < ?",
        config.database, config.table
    );
    let mut params = vec![
        quote(&format!("{from}T00:00:00Z")),
        quote(&format!("{}T00:00:00Z", to.succ_opt().unwrap())),
    ];
    if let Some(partition) = &config.date_partition {
        query.push_str(&format!(" AND \"{partition}\" BETWEEN ? AND ?"));
        params.extend([
            quote(&from.format("%Y/%m/%d").to_string()),
            quote(&to.format("%Y/%m/%d").to_string()),
        ]);
    }
    for (column, value) in [
        ("eventname", &request.event_name),
        ("recipientaccountid", &request.account),
        ("awsregion", &request.region),
    ] {
        if !value.is_empty() {
            query.push_str(&format!(" AND {column} = ?"));
            params.push(quote(value));
        }
    }
    if let Some(partition) = &config.region_partition
        && !request.region.is_empty()
    {
        query.push_str(&format!(" AND \"{partition}\" = ?"));
        params.push(quote(&request.region));
    }
    if request.errors_only {
        query.push_str(" AND nullif(errorcode, '') IS NOT NULL");
    }
    query.push_str(&format!(
        " ORDER BY eventtime DESC, eventid LIMIT {}",
        limit + 1
    ));
    let mut input = json!({"WorkGroup":config.workgroup,"QueryExecutionContext":{"Database":config.database},"QueryString":query,"ExecutionParameters":params});
    if let Some(location) = &config.output_location {
        input["ResultConfiguration"] = json!({"OutputLocation":location});
    }
    input
}

pub async fn queue_worker(
    aws: Arc<Aws>,
    store: Store,
    url: String,
    state: Arc<Mutex<std::collections::BTreeMap<String, Json>>>,
) {
    let mut count = 0;
    let mut rejected = 0;
    loop {
        match aws.poll_queue(&url, &store).await {
            Ok((accepted, invalid)) => {
                count += accepted;
                rejected += invalid;
                state.lock().await.insert(
                    url.clone(),
                    json!({"checked_at":now(),"received":count,"rejected":rejected,"error":null}),
                );
                // The AWS API long-polls. This also avoids spinning on an empty response from a local fixture.
                if accepted == 0 {
                    sleep(StdDuration::from_millis(300)).await;
                }
            }
            Err(error) => {
                tracing::warn!(%error, "SQS 采集失败");
                state.lock().await.insert(url.clone(), json!({"checked_at":now(),"received":count,"rejected":rejected,"error":error.to_string()}));
                sleep(StdDuration::from_secs(15)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn athena_builds_a_bounded_query_with_parameters_and_partition_filter() {
        let config = AthenaConfig {
            region: "us-east-1".into(),
            database: "audit".into(),
            table: "trails".into(),
            workgroup: "security".into(),
            date_partition: Some("day".into()),
            region_partition: Some("log_region".into()),
            output_location: Some("s3://example-results/security-monitor/".into()),
        };
        let query = AuditRequest {
            mode: "athena".into(),
            from: "2026-01-01".into(),
            to: "2026-01-02".into(),
            event_name: "name'with quote".into(),
            account: "123456789012".into(),
            region: "us-east-1".into(),
            errors_only: true,
            limit: Some(30),
        };
        let input = athena_query(
            &config,
            &query,
            query.from.parse().unwrap(),
            query.to.parse().unwrap(),
            30,
        );
        let sql = input["QueryString"].as_str().unwrap();
        assert!(sql.contains("\"day\" BETWEEN ? AND ?"));
        assert!(sql.contains("AND eventname = ?"));
        assert!(sql.contains("AND \"log_region\" = ?"));
        assert!(!sql.contains(&query.event_name));
        assert!(sql.ends_with("LIMIT 31"));
        assert_eq!(
            input["ResultConfiguration"]["OutputLocation"],
            "s3://example-results/security-monitor/"
        );
        assert_eq!(
            input["ExecutionParameters"],
            json!([
                "'2026-01-01T00:00:00Z'",
                "'2026-01-03T00:00:00Z'",
                "'2026/01/01'",
                "'2026/01/02'",
                "'name''with quote'",
                "'123456789012'",
                "'us-east-1'",
                "'us-east-1'",
            ])
        );
    }
}
#[test]
fn empty_aws_pagination_token_means_last_page() {
    assert_eq!(next_token(&json!({ "NextToken": "" })), None);
    assert_eq!(next_token(&json!({})), None);
    assert_eq!(next_token(&json!({ "NextToken": "next" })), Some("next"));
}
