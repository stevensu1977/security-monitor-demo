use anyhow::{Context, Result, bail, ensure};
use std::{env, net::SocketAddr, path::PathBuf, str::FromStr};

pub struct Config {
    pub demo: bool,
    pub bind: SocketAddr,
    pub token: Option<String>,
    pub data_dir: PathBuf,
    pub web_dir: PathBuf,
    pub profile: Option<String>,
    pub regions: Vec<String>,
    pub security_hub_regions: Vec<String>,
    pub queues: Vec<String>,
    pub athena: Option<AthenaConfig>,
    pub baseline_roles: Vec<String>,
    pub baseline_external_id: Option<String>,
    pub baseline_exceptions: Option<String>,
    pub python: String,
    pub refresh_secs: u64,
    pub cloudtrail_pages: usize,
    pub retention_days: i64,
}

pub struct AthenaConfig {
    pub region: String,
    pub database: String,
    pub table: String,
    pub workgroup: String,
    pub date_partition: Option<String>,
    pub region_partition: Option<String>,
    pub output_location: Option<String>,
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|s| !s.trim().is_empty())
}

fn list(name: &str) -> Vec<String> {
    var(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn number<T>(name: &str, default: T, min: T, max: T) -> Result<T>
where
    T: FromStr + PartialOrd,
{
    let Some(value) = var(name) else {
        return Ok(default);
    };
    let value: T = value
        .parse()
        .ok()
        .with_context(|| format!("{name} must be a number"))?;
    ensure!(value >= min && value <= max, "{name} is out of range");
    Ok(value)
}

fn identifier(name: &str) -> Result<String> {
    let value = var(name).with_context(|| format!("missing {name}"))?;
    ensure!(valid_identifier(&value), "invalid Athena identifier {name}");
    Ok(value)
}

pub fn valid_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 128
        && bytes
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

pub fn valid_region(region: &str) -> bool {
    region.len() <= 32
        && region.contains('-')
        && region
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

impl Config {
    pub fn load() -> Result<Self> {
        dotenvy::dotenv().ok();
        let demo = match var("MONITOR_MODE").as_deref() {
            None | Some("demo") => true,
            Some("aws") => false,
            _ => bail!("MONITOR_MODE must be demo or aws"),
        };
        let token = var("MONITOR_TOKEN");
        ensure!(
            demo || token.as_ref().is_some_and(|value| value.len() >= 32),
            "AWS mode requires MONITOR_TOKEN of at least 32 characters"
        );
        let bind: SocketAddr = var("MONITOR_BIND")
            .as_deref()
            .unwrap_or("127.0.0.1:8789")
            .parse()
            .context("invalid MONITOR_BIND")?;
        let mut regions = list("MONITOR_AWS_REGIONS");
        if regions.is_empty() {
            regions.push(
                var("AWS_REGION")
                    .or_else(|| var("AWS_DEFAULT_REGION"))
                    .unwrap_or_else(|| "us-east-1".into()),
            );
        }
        regions.sort();
        regions.dedup();
        ensure!(
            regions.iter().all(|region| valid_region(region)),
            "invalid AWS region"
        );
        let mut security_hub_regions = list("MONITOR_SECURITY_HUB_REGIONS");
        security_hub_regions.sort();
        security_hub_regions.dedup();
        ensure!(
            security_hub_regions
                .iter()
                .all(|region| valid_region(region)),
            "invalid Security Hub region"
        );
        let date_partition = var("ATHENA_DATE_PARTITION");
        let date_partition = date_partition
            .map(|_| identifier("ATHENA_DATE_PARTITION"))
            .transpose()?;
        let athena = if ["ATHENA_DATABASE", "ATHENA_TABLE", "ATHENA_WORKGROUP"]
            .iter()
            .any(|name| var(name).is_some())
        {
            let region = var("ATHENA_REGION").unwrap_or_else(|| regions[0].clone());
            ensure!(valid_region(&region), "invalid ATHENA_REGION");
            let region_partition = var("ATHENA_REGION_PARTITION")
                .map(|_| identifier("ATHENA_REGION_PARTITION"))
                .transpose()?;
            let output_location = var("ATHENA_OUTPUT_LOCATION");
            if let Some(location) = &output_location {
                ensure!(
                    location.strip_prefix("s3://").is_some_and(|path| {
                        !path.is_empty()
                            && !path.starts_with('/')
                            && !path.contains(char::is_whitespace)
                    }),
                    "ATHENA_OUTPUT_LOCATION must be an S3 URI"
                );
            }
            Some(AthenaConfig {
                region,
                database: identifier("ATHENA_DATABASE")?,
                table: identifier("ATHENA_TABLE")?,
                workgroup: var("ATHENA_WORKGROUP").context("missing ATHENA_WORKGROUP")?,
                date_partition,
                region_partition,
                output_location,
            })
        } else {
            None
        };
        let queues = list("EVENTBRIDGE_QUEUE_URLS");
        for queue in &queues {
            queue_region(queue).with_context(|| format!("invalid SQS queue URL: {queue}"))?;
        }
        Ok(Self {
            demo,
            bind,
            token,
            regions,
            security_hub_regions,
            queues,
            athena,
            data_dir: var("MONITOR_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".monitor-data")),
            web_dir: var("MONITOR_WEB_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("frontend/dist")),
            profile: var("AWS_PROFILE"),
            python: var("BASELINE_PYTHON").unwrap_or_else(|| "python3".into()),
            baseline_roles: list("BASELINE_ROLE_ARNS"),
            baseline_external_id: var("BASELINE_EXTERNAL_ID"),
            baseline_exceptions: var("BASELINE_EXCEPTIONS"),
            refresh_secs: number("MONITOR_SYNC_SECONDS", 300, 60, 3600)?,
            cloudtrail_pages: number("MONITOR_CLOUDTRAIL_PAGES", 10, 1, 100)?,
            retention_days: number("MONITOR_RETENTION_DAYS", 90, 7, 730)?,
        })
    }
}

pub fn queue_region(url: &str) -> Option<&str> {
    let (host, path) = url.strip_prefix("https://")?.split_once('/')?;
    let suffix = host.strip_prefix("sqs.")?;
    let (region, suffix) = suffix.split_once('.')?;
    let (account, name) = path.split_once('/')?;
    (matches!(suffix, "amazonaws.com" | "amazonaws.com.cn")
        && valid_region(region)
        && account.len() == 12
        && account.bytes().all(|c| c.is_ascii_digit())
        && !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || [b'-', b'_', b'.'].contains(&c)))
    .then_some(region)
}
