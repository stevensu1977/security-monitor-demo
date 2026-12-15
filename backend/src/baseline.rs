use crate::{
    config::Config,
    model::{Json, now, text},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap},
    io::{Cursor, Read},
    time::Duration,
};
use tokio::{process::Command, time::timeout};
use zip::ZipArchive;

const ARCHIVE: &[u8] = include_bytes!("../../aws-security-check-kit.zip");

#[derive(Clone, Serialize)]
pub struct Control {
    id: String,
    title: String,
    wa: String,
    severity: String,
    requirement: String,
    remediation: String,
}

#[derive(Clone, Serialize)]
pub struct Manual {
    id: String,
    title: String,
    wa: String,
    requirement: String,
}

pub struct Kit {
    pub controls: Vec<Control>,
    pub manual: Vec<Manual>,
    scanner: Vec<u8>,
}

#[derive(Deserialize)]
pub struct ResultFilter {
    pub control: Option<String>,
    pub status: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

fn entry(zip: &mut ZipArchive<Cursor<&[u8]>>, name: &str) -> Result<Vec<u8>> {
    let mut file = zip.by_name(&format!("aws-security-check-kit/{name}"))?;
    let mut result = Vec::new();
    file.read_to_end(&mut result)?;
    Ok(result)
}

impl Kit {
    pub fn load() -> Result<Self> {
        let mut zip = ZipArchive::new(Cursor::new(ARCHIVE))?;
        let catalog = entry(&mut zip, "control-catalog.csv")?;
        let controls = csv::Reader::from_reader(catalog.as_slice())
            .records()
            .map(|record| {
                let record = record?;
                Ok(Control {
                    id: record[0].into(),
                    title: record[1].into(),
                    wa: record[2].into(),
                    severity: record[3].into(),
                    requirement: record[4].into(),
                    remediation: record[5].into(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let checklist = entry(&mut zip, "manual-checklist.csv")?;
        let manual = csv::Reader::from_reader(checklist.as_slice())
            .records()
            .map(|record| {
                let record = record?;
                Ok(Manual {
                    id: record[0].into(),
                    title: record[1].into(),
                    wa: record[2].into(),
                    requirement: record[3].into(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let scanner = entry(&mut zip, "aws_security_check.py")?;
        Ok(Self {
            controls,
            manual,
            scanner,
        })
    }

    pub async fn scan(&self, config: &Config) -> Result<Json> {
        let work_dir = tempfile::tempdir()?;
        let script = work_dir.path().join("aws_security_check.py");
        tokio::fs::write(&script, &self.scanner).await?;
        let report_path = work_dir.path().join("report");
        let mut command = Command::new(&config.python);
        command
            .kill_on_drop(true)
            .env("PYTHONUTF8", "1")
            .arg(script)
            .arg("--out")
            .arg(&report_path)
            .arg("--home-region")
            .arg(&config.regions[0])
            .arg("--regions")
            .args(&config.regions);
        if let Some(profile) = &config.profile {
            command.arg("--profile").arg(profile);
        }
        if let Some(path) = &config.baseline_exceptions {
            command.arg("--exceptions").arg(path);
        }
        for role in &config.baseline_roles {
            command.arg("--role-arn").arg(role);
        }
        if let Some(external_id) = &config.baseline_external_id {
            command.arg("--external-id").arg(external_id);
        }
        let result = timeout(Duration::from_secs(3600), command.output())
            .await
            .context("基线扫描超过一小时")?
            .context("无法启动基线检查，请检查 BASELINE_PYTHON")?;
        ensure!(
            matches!(result.status.code(), Some(0..=2)),
            "基线扫描无法完成：{}",
            String::from_utf8_lossy(&result.stderr)
                .chars()
                .take(500)
                .collect::<String>()
        );
        let report = tokio::fs::read(report_path.join("report.json")).await?;
        let report: Json = serde_json::from_slice(&report)?;
        ensure!(report["results"].is_array(), "基线报告格式无效");
        Ok(report)
    }

    pub fn demo_report(&self, regions: &[String]) -> Json {
        let started = now();
        let rows = self.controls.iter().map(|control| {
            let (status, resource, evidence) = match control.id.as_str() {
                "IAM-05" => ("FAIL", "iam-user/legacy-ci", json!({"idle_days":124,"threshold_days":90})),
                "IAM-07" => ("REVIEW", "policy/ExampleOperations", json!({"reason":"检查宽泛权限的适用条件"})),
                "DET-02" | "LOG-06" | "LOG-07" | "KEY-02" => ("REVIEW", "demo-resource", json!({"reason":"需与资产台账和已批准配置比对"})),
                "DET-03" => ("FAIL", "example-guardduty-finding", json!({"severity":8.1,"archived":false})),
                "NET-01" => ("FAIL", "sg-0a2c48b305e9ae222", json!({"sensitive_ports":[22],"public_cidr":"0.0.0.0/0"})),
                "CMP-05" => ("FAIL", "i-0c2e47b8aa73fe114", json!({"tag_count":0,"state":"running"})),
                "APP-01" | "APP-02" => ("NA", "*", json!({"reason":"无适用集群"})),
                _ => ("PASS", "demo-resource", json!({"checked":true})),
            };
            json!({"account":"123456789012","region":if control.id.starts_with("IAM-") { "global" } else { &regions[0] },
                "control":control.id,"title":control.title,"wa":control.wa,"severity":control.severity,"resource":resource,"status":status,
                "evidence":evidence,"remediation":control.remediation,"checked_at":started})
        }).collect::<Vec<_>>();
        let mut counts = BTreeMap::<String, usize>::new();
        for row in &rows {
            *counts.entry(text(row, "status")).or_default() += 1;
        }
        json!({"tool_version":"1.1.0","generated_at":started,"scope":{"requested_regions":regions,"accounts":[{"account":"123456789012","scanned_regions":regions}],"ended_at":started},"status_counts":counts,"exit_code":1,"results":rows,"exceptions_supplied":0,"demo":true})
    }

    pub fn summary(&self, report: &Json) -> Json {
        let mut aggregate = HashMap::<&str, (&str, usize)>::new();
        if let Some(rows) = report["results"].as_array() {
            for row in rows {
                let Some(control) = row["control"].as_str() else {
                    continue;
                };
                let status = row["status"].as_str().unwrap_or("UNKNOWN");
                let entry = aggregate.entry(control).or_insert((status, 0));
                if rank(status) > rank(entry.0) {
                    entry.0 = status;
                }
                entry.1 += 1;
            }
        }
        let controls = self
            .controls
            .iter()
            .map(|control| {
                let mut payload = json!(control);
                let (status, count) = aggregate
                    .get(control.id.as_str())
                    .copied()
                    .unwrap_or(("PENDING", 0));
                payload["status"] = json!(status);
                payload["records"] = json!(count);
                payload
            })
            .collect::<Vec<_>>();
        let mut counts = BTreeMap::<&str, usize>::new();
        for control in &controls {
            *counts
                .entry(control["status"].as_str().unwrap())
                .or_default() += 1;
        }
        json!({"controls":controls,"manual":self.manual,"counts":counts,"generated_at":report["generated_at"],"scope":report["scope"],"result_counts":report["status_counts"]})
    }
}

fn rank(status: &str) -> u8 {
    match status {
        "FAIL" => 7,
        "UNKNOWN" => 6,
        "REVIEW" => 5,
        "EXEMPT" => 4,
        "PASS" => 3,
        "NA" => 2,
        "SKIP" => 1,
        _ => 0,
    }
}

pub fn results(report: Json, filter: ResultFilter) -> Json {
    let empty = Vec::new();
    let offset = filter.offset.unwrap_or_default();
    let limit = filter.limit.unwrap_or(50).clamp(1, 100);
    let items: Vec<_> = report["results"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter(|row| {
            filter
                .control
                .as_deref()
                .is_none_or(|id| row["control"] == id)
                && filter
                    .status
                    .as_deref()
                    .is_none_or(|status| row["status"] == status)
        })
        .collect();
    json!({"total":items.len(),"items":items.into_iter().skip(offset).take(limit).collect::<Vec<_>>()})
}
