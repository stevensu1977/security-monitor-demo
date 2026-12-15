use anyhow::{Context, Result, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub type Json = Value;

pub fn timestamp(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn now() -> String {
    timestamp(Utc::now())
}

pub fn text(value: &Json, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_owned()
}

pub fn first_text(values: &[&Json]) -> String {
    values
        .iter()
        .find_map(|value| value.as_str().filter(|s| !s.is_empty()))
        .unwrap_or_default()
        .to_owned()
}

pub const SENSITIVE: &[&str] = &[
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "UpdateDetector",
    "DeleteDetector",
    "CreateAccessKey",
    "CreateLoginProfile",
    "DeactivateMFADevice",
    "UpdateAssumeRolePolicy",
    "AttachRolePolicy",
    "AttachUserPolicy",
    "PutRolePolicy",
    "PutUserPolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "PutBucketPolicy",
    "DeleteBucketPolicy",
    "PutBucketAcl",
    "PutBucketPublicAccessBlock",
    "DeleteBucketPublicAccessBlock",
    "PutPublicAccessBlock",
    "DeletePublicAccessBlock",
    "PutBucketVersioning",
    "PutObjectLockConfiguration",
    "PutBucketObjectLockConfiguration",
    "DisableKey",
    "ScheduleKeyDeletion",
    "PutKeyPolicy",
    "AuthorizeSecurityGroupIngress",
    "CreateUser",
    "DeleteUser",
    "PutRolePermissionsBoundary",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub source_id: String,
    pub source: String,
    pub service: String,
    pub title: String,
    pub summary: String,
    pub severity: String,
    pub status: String,
    pub account: String,
    pub region: String,
    pub time: String,
    pub updated_at: String,
    pub actor: String,
    pub ip: String,
    pub channel: String,
    pub error_code: String,
    pub evidence: Json,
}

fn event_key(source: &str, account: &str, region: &str, id: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("{source}\0{account}\0{region}\0{id}"))
    )
}

fn parse_time(value: String) -> Result<String> {
    Ok(timestamp(
        value.parse::<DateTime<Utc>>().context("事件时间格式无效")?,
    ))
}

pub fn cloudtrail(detail: &Json, wrapper: &Json, channel: &str) -> Result<Event> {
    let id = first_text(&[&detail["eventID"], &wrapper["EventId"]]);
    let account = first_text(&[
        &detail["recipientAccountId"],
        &wrapper["account"],
        &detail["userIdentity"]["accountId"],
    ]);
    let region = first_text(&[&detail["awsRegion"], &wrapper["region"]]);
    let title = first_text(&[&detail["eventName"], &wrapper["EventName"]]);
    let service = first_text(&[&detail["eventSource"], &wrapper["EventSource"]]);
    if [&id, &title, &account, &region]
        .iter()
        .any(|field| field.is_empty())
    {
        bail!("CloudTrail 事件缺少标识、操作、账户或区域")
    }
    let time = parse_time(first_text(&[
        &detail["eventTime"],
        &wrapper["EventTime"],
        &wrapper["time"],
    ]))?;
    let result = text(&detail["responseElements"], "ConsoleLogin");
    let error_code = text(detail, "errorCode");
    let root_login =
        title == "ConsoleLogin" && result == "Success" && detail["userIdentity"]["type"] == "Root";
    let monitoring_disabled = title == "UpdateDetector"
        && service == "guardduty.amazonaws.com"
        && detail["requestParameters"]["enable"] == false;
    let high_risk_change = matches!(
        title.as_str(),
        "StopLogging" | "DeleteTrail" | "DeleteDetector" | "ScheduleKeyDeletion"
    ) || monitoring_disabled;
    let severity = if error_code.is_empty() && (root_login || high_risk_change) {
        "HIGH"
    } else if SENSITIVE.contains(&title.as_str())
        || (title == "ConsoleLogin" && (result == "Failure" || !error_code.is_empty()))
    {
        "MEDIUM"
    } else {
        "INFO"
    };
    let actor = first_text(&[
        &detail["userIdentity"]["arn"],
        &wrapper["Username"],
        &detail["userIdentity"]["principalId"],
        &detail["userIdentity"]["invokedBy"],
    ]);
    let policy_name = if service == "iam.amazonaws.com" {
        let name = first_text(&[
            &detail["requestParameters"]["policyName"],
            &detail["responseElements"]["policy"]["policyName"],
        ]);
        if name.is_empty() {
            first_text(&[
                &detail["requestParameters"]["policyArn"],
                &detail["responseElements"]["policy"]["arn"],
            ])
            .rsplit_once('/')
            .map(|(_, name)| name.to_owned())
            .unwrap_or_default()
        } else {
            name
        }
    } else {
        String::new()
    };
    let summary = if !result.is_empty() {
        format!("控制台登录 · {result}")
    } else if !policy_name.is_empty() {
        format!("IAM 策略 · {policy_name}")
    } else {
        service.clone()
    };
    let mut evidence = json!({
        "identity_type": detail["userIdentity"]["type"],
        "read_only": detail["readOnly"],
        "console_login": result,
        "event_category": detail["eventCategory"]
    });
    if !policy_name.is_empty() {
        evidence["policy_name"] = json!(policy_name);
    }
    Ok(Event {
        id: event_key("cloudtrail", &account, &region, &id),
        source_id: id,
        source: "cloudtrail".into(),
        service,
        title,
        summary,
        severity: severity.into(),
        status: if severity == "INFO" {
            "RECORDED"
        } else {
            "OPEN"
        }
        .into(),
        account,
        region,
        updated_at: time.clone(),
        time,
        actor,
        ip: text(detail, "sourceIPAddress"),
        channel: channel.into(),
        error_code,
        evidence,
    })
}

pub fn guardduty(detail: &Json, wrapper: &Json, channel: &str) -> Result<Event> {
    let id = first_text(&[&detail["id"], &detail["Id"]]);
    let account = first_text(&[
        &detail["accountId"],
        &detail["AccountId"],
        &wrapper["account"],
    ]);
    let region = first_text(&[&detail["region"], &detail["Region"], &wrapper["region"]]);
    let finding_type = first_text(&[&detail["type"], &detail["Type"]]);
    let title = first_text(&[
        &detail["title"],
        &detail["Title"],
        &detail["type"],
        &detail["Type"],
    ]);
    if [&id, &title, &account, &region]
        .iter()
        .any(|field| field.is_empty())
    {
        bail!("GuardDuty 发现缺少标识、标题、账户或区域")
    }
    let updated_at = parse_time(first_text(&[
        &detail["updatedAt"],
        &detail["UpdatedAt"],
        &wrapper["time"],
    ]))?;
    let created = first_text(&[&detail["createdAt"], &detail["CreatedAt"]]);
    let time = if created.is_empty() {
        updated_at.clone()
    } else {
        parse_time(created)?
    };
    let score = detail["severity"]
        .as_f64()
        .or_else(|| detail["Severity"].as_f64())
        .context("GuardDuty 发现缺少严重性")?;
    let severity = match score {
        s if s >= 9.0 => "CRITICAL",
        s if s >= 7.0 => "HIGH",
        s if s >= 4.0 => "MEDIUM",
        _ => "LOW",
    };
    let service_detail = if detail["service"].is_object() {
        &detail["service"]
    } else {
        &detail["Service"]
    };
    let resource = if detail["resource"].is_object() {
        &detail["resource"]
    } else {
        &detail["Resource"]
    };
    let actor = first_text(&[
        &resource["instanceDetails"]["instanceId"],
        &resource["InstanceDetails"]["InstanceId"],
        &resource["accessKeyDetails"]["userName"],
        &resource["AccessKeyDetails"]["UserName"],
    ]);
    let archived = service_detail["archived"]
        .as_bool()
        .or_else(|| service_detail["Archived"].as_bool())
        .unwrap_or_default();
    Ok(Event {
        id: event_key("guardduty", &account, &region, &id),
        source_id: id,
        source: "guardduty".into(),
        service: finding_type.clone(),
        title,
        summary: first_text(&[&detail["description"], &detail["Description"]]),
        severity: severity.into(),
        status: "OPEN".into(),
        account,
        region,
        time,
        updated_at,
        actor,
        ip: String::new(),
        channel: channel.into(),
        error_code: String::new(),
        evidence: json!({ "finding_type": finding_type, "severity_score": score, "count": service_detail["count"].as_u64().or_else(|| service_detail["Count"].as_u64()), "archived": archived, "resource_type": first_text(&[&resource["resourceType"], &resource["ResourceType"]]) }),
    })
}

pub fn security_hub(finding: &Json, wrapper: &Json, channel: &str) -> Result<Event> {
    let info = &finding["finding_info"];
    let cloud = &finding["cloud"];
    let resource = &finding["resources"][0];
    let product = &finding["metadata"]["product"];
    let id = text(info, "uid");
    let account = first_text(&[&cloud["account"]["uid"], &wrapper["account"]]);
    let region = first_text(&[&cloud["region"], &resource["region"], &wrapper["region"]]);
    let title = text(info, "title");
    anyhow::ensure!(
        [&id, &account, &region, &title]
            .iter()
            .all(|field| !field.is_empty()),
        "Security Hub 发现缺少标识、账户、区域或标题"
    );
    let field_time = |date: &Json, millis: &Json| {
        date.as_str()
            .and_then(|value| parse_time(value.to_owned()).ok())
            .or_else(|| {
                millis
                    .as_i64()
                    .and_then(DateTime::from_timestamp_millis)
                    .map(timestamp)
            })
    };
    let updated_at = field_time(&info["modified_time_dt"], &info["modified_time"])
        .or_else(|| field_time(&finding["time_dt"], &finding["time"]))
        .or_else(|| field_time(&wrapper["time"], &Json::Null))
        .context("Security Hub 发现缺少更新时间")?;
    let time = field_time(&info["created_time_dt"], &info["created_time"])
        .unwrap_or_else(|| updated_at.clone());
    let severity = match finding["severity_id"].as_u64() {
        Some(2) => "LOW",
        Some(3) => "MEDIUM",
        Some(4) => "HIGH",
        Some(5 | 6) => "CRITICAL",
        _ => match text(finding, "severity").to_ascii_lowercase().as_str() {
            "low" => "LOW",
            "medium" => "MEDIUM",
            "high" => "HIGH",
            "critical" | "fatal" => "CRITICAL",
            _ => "INFO",
        },
    };
    let finding_status = text(finding, "status");
    let status = match finding_status.to_ascii_lowercase().as_str() {
        "resolved" | "suppressed" | "archived" | "closed" => "RESOLVED",
        _ if severity == "INFO" => "RECORDED",
        "in progress" => "ACKNOWLEDGED",
        _ => "OPEN",
    };
    Ok(Event {
        id: event_key("securityhub", &account, &region, &id),
        source_id: id,
        source: "securityhub".into(),
        service: text(product, "name"),
        title,
        summary: text(info, "desc"),
        severity: severity.into(),
        status: status.into(),
        account,
        region,
        time,
        updated_at,
        actor: text(resource, "uid"),
        ip: String::new(),
        channel: channel.into(),
        error_code: String::new(),
        evidence: json!({
            "finding_status": finding_status,
            "finding_type": finding["class_name"],
            "severity_id": finding["severity_id"],
            "resources": finding["resources"],
            "related_findings": info["related_events"],
            "remediation": finding["remediation"],
        }),
    })
}

pub fn from_eventbridge(event: &Json) -> Result<Vec<Event>> {
    let detail = &event["detail"];
    match event["detail-type"].as_str() {
        Some("GuardDuty Finding") if event["source"] == "aws.guardduty" => {
            Ok(vec![guardduty(detail, event, "EventBridge")?])
        }
        Some("Findings Imported V2") if event["source"] == "aws.securityhub" => {
            if let Some(findings) = detail["findings"].as_array() {
                anyhow::ensure!(!findings.is_empty(), "Security Hub 事件缺少发现");
                findings
                    .iter()
                    .map(|finding| security_hub(finding, event, "EventBridge"))
                    .collect()
            } else {
                Ok(vec![security_hub(detail, event, "EventBridge")?])
            }
        }
        Some(
            "AWS API Call via CloudTrail"
            | "AWS Console Sign In via CloudTrail"
            | "AWS Service Event via CloudTrail",
        ) => Ok(vec![cloudtrail(detail, event, "EventBridge")?]),
        _ => bail!("不支持的 EventBridge 事件类型"),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuditRequest {
    pub mode: String,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub event_name: String,
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub errors_only: bool,
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuditRow {
    pub time: String,
    pub event_name: String,
    pub service: String,
    pub account: String,
    pub region: String,
    pub actor: String,
    pub ip: String,
    pub error_code: String,
    pub event_id: String,
}

impl From<Event> for AuditRow {
    fn from(event: Event) -> Self {
        Self {
            time: event.time,
            event_name: event.title,
            service: event.service,
            account: event.account,
            region: event.region,
            actor: event.actor,
            ip: event.ip,
            error_code: event.error_code,
            event_id: event.source_id,
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct AuditResult {
    pub rows: Vec<AuditRow>,
    pub truncated: bool,
    pub scanned_bytes: Option<u64>,
    pub query_id: Option<String>,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_hub_v2_batch_uses_finding_identity_and_affected_region() {
        let finding = json!({
            "finding_info": {"uid": "finding-1", "title": "Example exposure",
                "modified_time": 1767225600000_i64},
            "metadata": {"product": {"name": "Security Hub"}},
            "cloud": {"account": {"uid": "123456789012"}, "region": "us-west-2"},
            "resources": [{"uid": "instance-1"}],
            "severity_id": 5, "status": "In Progress",
        });
        let lookup = security_hub(&finding, &Json::Null, "Security Hub API").unwrap();
        let mut resolved = finding.clone();
        resolved["finding_info"]["uid"] = json!("finding-2");
        resolved["status"] = json!("Resolved");
        let events = from_eventbridge(&json!({
            "source": "aws.securityhub", "detail-type": "Findings Imported V2",
            "region": "us-east-1", "detail": {"findings": [finding, resolved]},
        }))
        .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, lookup.id);
        assert_eq!(events[0].region, "us-west-2");
        assert_eq!(events[0].channel, "EventBridge");
        assert_eq!(events[0].severity, "CRITICAL");
        assert_eq!(events[0].status, "ACKNOWLEDGED");
        assert_eq!(events[0].updated_at, "2026-01-01T00:00:00.000Z");
        assert_eq!(events[1].status, "RESOLVED");
    }

    #[test]
    fn cloudtrail_lookup_and_eventbridge_share_event_identity() {
        let detail = json!({
            "eventID": "event-123", "eventTime": "2026-01-01T00:00:00Z",
            "eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com",
            "recipientAccountId": "123456789012", "awsRegion": "us-east-1",
            "requestParameters": { "sensitive": "only in the raw record" },
        });
        let lookup = cloudtrail(&detail, &Json::Null, "CloudTrail API").unwrap();
        let event = from_eventbridge(&json!({
            "source": "aws.cloudtrail", "detail-type": "AWS API Call via CloudTrail", "detail": detail,
        })).unwrap().pop().unwrap();
        assert_eq!(event.id, lookup.id);
        assert_eq!(event.severity, "HIGH");
        assert!(
            !serde_json::to_string(&event)
                .unwrap()
                .contains("only in the raw record")
        );
    }

    #[test]
    fn cloudtrail_escalates_successful_root_login_and_detector_disable() {
        let mut detail = json!({
            "eventID": "event-234", "eventTime": "2026-01-01T00:00:00Z",
            "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
            "recipientAccountId": "123456789012", "awsRegion": "us-east-1",
            "userIdentity": {"type": "Root"},
            "responseElements": {"ConsoleLogin": "Success"},
        });
        let severity = |detail: &Json| {
            cloudtrail(detail, &Json::Null, "EventBridge")
                .unwrap()
                .severity
        };
        assert_eq!(severity(&detail), "HIGH");
        detail["userIdentity"]["type"] = json!("IAMUser");
        assert_eq!(severity(&detail), "INFO");
        detail["eventName"] = json!("UpdateDetector");
        detail["eventSource"] = json!("guardduty.amazonaws.com");
        detail["requestParameters"] = json!({"enable": false});
        assert_eq!(severity(&detail), "HIGH");
        detail["errorCode"] = json!("AccessDenied");
        assert_eq!(severity(&detail), "MEDIUM");
    }

    #[test]
    fn cloudtrail_keeps_the_iam_policy_name_from_a_policy_version_event() {
        let detail = json!({
            "eventID": "event-345",
            "eventTime": "2026-01-01T00:00:00Z",
            "eventName": "CreatePolicyVersion",
            "eventSource": "iam.amazonaws.com",
            "recipientAccountId": "123456789012",
            "awsRegion": "us-east-1",
            "requestParameters": {
                "policyArn": "arn:aws:iam::123456789012:policy/example/ExampleAuditPolicy",
                "policyDocument": "only in the raw record"
            }
        });
        let event = cloudtrail(&detail, &Json::Null, "EventBridge").unwrap();
        assert_eq!(event.evidence["policy_name"], "ExampleAuditPolicy");
        assert!(
            !event
                .evidence
                .to_string()
                .contains("only in the raw record")
        );
    }
}
