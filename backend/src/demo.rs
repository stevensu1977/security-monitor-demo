use crate::{
    credential_report::{AccessKey, CredentialReport},
    model::{Event, cloudtrail, guardduty, now},
};
use anyhow::Result;
use chrono::{Duration, Utc};
use serde_json::json;

const ACCOUNT: &str = "123456789012";
const ACTIONS: &[(&str, &str)] = &[
    ("RunInstances", "ec2.amazonaws.com"),
    ("ListBuckets", "s3.amazonaws.com"),
    ("AssumeRole", "sts.amazonaws.com"),
    ("CreateAccessKey", "iam.amazonaws.com"),
    ("DescribeInstances", "ec2.amazonaws.com"),
    ("GetBucketPolicy", "s3.amazonaws.com"),
    ("DescribeTrail", "cloudtrail.amazonaws.com"),
    ("ConsoleLogin", "signin.amazonaws.com"),
    ("CreateTags", "ec2.amazonaws.com"),
    ("ListRoles", "iam.amazonaws.com"),
    ("PutBucketPolicy", "s3.amazonaws.com"),
    ("DescribeSecurityGroups", "ec2.amazonaws.com"),
];

pub fn events() -> Result<Vec<Event>> {
    let now = Utc::now();
    let day = now.date_naive();
    let regions = ["us-east-1", "us-west-2", "ap-southeast-1"];
    let mut events = Vec::new();
    for (ago, count) in [
        18, 49, 38, 56, 30, 22, 32, 24, 31, 13, 32, 25, 21, 39, 26, 11, 29, 32,
    ]
    .into_iter()
    .enumerate()
    {
        let date = day - chrono::Days::new(ago as u64);
        let start = date.and_hms_opt(0, 0, 0).unwrap().and_utc();
        let available = if ago == 0 {
            (now - start).num_seconds().max(1)
        } else {
            86_400
        };
        for i in 0..count {
            let (name, service) = ACTIONS[(i * 7 + ago) % ACTIONS.len()];
            let at = start + Duration::seconds((i as i64 + 1) * available / (count as i64 + 1));
            let region = regions[(i + ago) % regions.len()];
            events.push(cloudtrail(&json!({"eventID":format!("demo-{date}-{i}"),"eventTime":at.to_rfc3339(),"eventName":name,"eventSource":service,"recipientAccountId":ACCOUNT,"awsRegion":region,"sourceIPAddress":"198.51.100.42","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::123456789012:assumed-role/PlatformOps/demo"},"eventCategory":"Management"}), &json!({}), "演示数据")?);
        }
        for i in 0..([2, 9, 6, 14, 6, 4, 9][ago % 7]) {
            let at = start + Duration::seconds((i as i64 + 1) * available / 24);
            let event = finding(
                &format!("demo-gd-{date}-{i}"),
                at,
                2.8 + ((i + ago) % 4) as f64,
                "EC2 实例出现异常网络活动",
                "Behavior:EC2/NetworkPortUnusual",
                regions[i % 3],
            )?;
            events.push(Event {
                status: if ago > 2 { "RESOLVED" } else { "ACKNOWLEDGED" }.into(),
                ..event
            });
        }
    }
    let moments = [
        (3, "GuardDuty"),
        (12, "StopLogging"),
        (28, "GuardDuty"),
        (46, "PutBucketPolicy"),
        (57, "CreateAccessKey"),
        (70, "ConsoleLogin"),
    ];
    for (i, (minutes, title)) in moments.into_iter().enumerate() {
        let time = now - Duration::minutes(minutes);
        if title == "GuardDuty" {
            let (score, title, kind) = if i == 0 {
                (
                    9.2,
                    "EC2 实例与已知恶意 IP 通信",
                    "ThreatIntel:EC2/MaliciousIPCaller.Custom",
                )
            } else {
                (
                    8.1,
                    "异常活动使用了 IAM 凭证",
                    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
                )
            };
            let event = finding(
                &format!("demo-latest-{i}"),
                time,
                score,
                title,
                kind,
                regions[i % 3],
            )?;
            events.push(Event {
                status: if i == 2 { "ACKNOWLEDGED" } else { "OPEN" }.into(),
                ..event
            });
        } else {
            let service = match title {
                "StopLogging" => "cloudtrail.amazonaws.com",
                "PutBucketPolicy" => "s3.amazonaws.com",
                "ConsoleLogin" => "signin.amazonaws.com",
                _ => "iam.amazonaws.com",
            };
            let event = cloudtrail(
                &json!({"eventID":format!("demo-latest-{i}"),"eventTime":time.to_rfc3339(),"eventName":title,"eventSource":service,"awsRegion":regions[i % 3],"recipientAccountId":ACCOUNT,"sourceIPAddress":"203.0.113.11","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::123456789012:user/platform-admin"},"errorCode":if title == "ConsoleLogin" { Some("FailedAuthentication") } else { None },"eventCategory":"Management"}),
                &json!({}),
                "EventBridge",
            )?;
            events.push(Event {
                status: if i == 4 { "RESOLVED" } else { "OPEN" }.into(),
                ..event
            });
        }
    }
    Ok(events)
}

fn finding(
    id: &str,
    at: chrono::DateTime<Utc>,
    score: f64,
    title: &str,
    kind: &str,
    region: &str,
) -> Result<Event> {
    guardduty(
        &json!({"id":id,"accountId":ACCOUNT,"region":region,"createdAt":at.to_rfc3339(),"updatedAt":at.to_rfc3339(),"title":title,"type":kind,
        "description":"GuardDuty 示例发现。请核对相关实例、凭证和活动时间。","severity":score,"resource":{"resourceType":"Instance","instanceDetails":{"instanceId":"i-0c2e47b8aa73fe114"}},"service":{"count":3,"archived":false}}),
        &json!({}),
        "EventBridge",
    )
}

pub fn sync() -> serde_json::Value {
    json!({"account":ACCOUNT,"finished_at":now(),"scopes":[{"region":"us-east-1","cloudtrail":{"count":32,"complete":true,"warnings":[]},"guardduty":{"count":5,"complete":true,"warnings":[]},"trail_warnings":[]}],
        "trails":[{"name":"security-audit-trail","region":"us-east-1","bucket":"example-audit-logs","multi_region":true,"logging":true,"delivered_at":now(),"error":""}]})
}

pub fn credential_report() -> Result<CredentialReport> {
    CredentialReport::from_csv(
        Utc::now() - Duration::hours(1),
        b"user,arn,user_creation_time,password_enabled,password_last_used,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_2_active,access_key_2_last_rotated\n\
          <root_account>,arn:aws:iam::123456789012:root,2025-04-01T10:00:00Z,not_supported,2025-04-01T10:45:00Z,true,false,N/A,false,N/A\n\
          platform-audit,arn:aws:iam::123456789012:user/platform-audit,2025-05-03T10:00:00Z,true,2025-11-20T09:00:00Z,true,false,N/A,false,N/A\n\
          legacy-build,arn:aws:iam::123456789012:user/legacy-build,2025-05-19T10:00:00Z,false,N/A,false,true,2025-06-01T10:00:00Z,false,N/A\n",
    )
}

pub fn access_keys(user: &str) -> Result<Vec<AccessKey>> {
    if user != "legacy-build" {
        return Ok(Vec::new());
    }
    Ok(vec![AccessKey {
        suffix: "DEMO".into(),
        status: "Active".into(),
        created_at: "2025-05-20T08:30:00Z".parse()?,
    }])
}
