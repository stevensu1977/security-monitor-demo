use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CredentialReport {
    Ready {
        generated_at: DateTime<Utc>,
        columns: Vec<String>,
        users: Vec<BTreeMap<String, String>>,
    },
    NotPresent,
    Expired,
    InProgress,
}

#[derive(Serialize)]
pub struct AccessKey {
    pub suffix: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

impl AccessKey {
    pub fn from_aws(value: &Value) -> Result<Self> {
        let key_id = value["AccessKeyId"]
            .as_str()
            .filter(|id| id.is_ascii() && id.len() >= 4)
            .context("IAM 访问密钥缺少有效标识")?;
        let status = value["Status"].as_str().context("IAM 访问密钥缺少状态")?;
        let created_at = value["CreateDate"]
            .as_str()
            .context("IAM 访问密钥缺少创建时间")?
            .parse()
            .context("IAM 访问密钥创建时间无效")?;
        Ok(Self {
            suffix: key_id[key_id.len() - 4..].to_owned(),
            status: status.to_owned(),
            created_at,
        })
    }
}

impl CredentialReport {
    pub fn from_aws(response: &Value) -> Result<Self> {
        ensure!(
            response["ReportFormat"] == "text/csv",
            "IAM 返回了未知报告格式"
        );
        let generated_at = response["GeneratedTime"]
            .as_str()
            .context("IAM 报告缺少生成时间")?
            .parse()
            .context("IAM 报告生成时间无效")?;
        let content = STANDARD
            .decode(response["Content"].as_str().context("IAM 报告缺少内容")?)
            .context("IAM 报告无法解码")?;
        Self::from_csv(generated_at, &content)
    }

    pub fn from_csv(generated_at: DateTime<Utc>, content: &[u8]) -> Result<Self> {
        let mut reader = csv::Reader::from_reader(content);
        let columns: Vec<_> = reader
            .headers()
            .context("无法读取 IAM 报告表头")?
            .iter()
            .map(str::to_owned)
            .collect();
        ensure!(
            columns.iter().any(|column| column == "user")
                && columns.iter().any(|column| column == "arn"),
            "IAM 报告缺少用户列"
        );
        let users = reader
            .records()
            .map(|record| {
                let record = record.context("无法读取 IAM 报告记录")?;
                Ok(columns
                    .iter()
                    .cloned()
                    .zip(record.iter().map(str::to_owned))
                    .collect())
            })
            .collect::<Result<_>>()?;
        Ok(Self::Ready {
            generated_at,
            columns,
            users,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_aws_blob_without_losing_quoted_fields_or_status_values() {
        let csv = b"user,arn,password_enabled,last_used,note\r\n<root_account>,arn:aws:iam::123456789012:root,not_supported,N/A,\"a,b\"\r\n";
        let result = CredentialReport::from_aws(&json!({
            "ReportFormat": "text/csv",
            "GeneratedTime": "2026-11-25T02:59:02+00:00",
            "Content": STANDARD.encode(csv),
        }))
        .unwrap();
        let CredentialReport::Ready { columns, users, .. } = result else {
            panic!("expected a parsed report");
        };
        assert_eq!(columns[0], "user");
        assert_eq!(users[0]["user"], "<root_account>");
        assert_eq!(users[0]["password_enabled"], "not_supported");
        assert_eq!(users[0]["last_used"], "N/A");
        assert_eq!(users[0]["note"], "a,b");
    }

    #[test]
    fn returns_creation_time_for_inactive_key_and_only_its_suffix() {
        let key = AccessKey::from_aws(&json!({
            "AccessKeyId": "EXAMPLEKEY1234",
            "Status": "Inactive",
            "CreateDate": "2026-01-15T12:34:56+00:00"
        }))
        .unwrap();
        assert_eq!(
            serde_json::to_value(key).unwrap(),
            json!({"suffix": "1234", "status": "Inactive", "created_at": "2026-01-15T12:34:56Z"})
        );
    }
}
