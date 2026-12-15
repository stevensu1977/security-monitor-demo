#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
用法: ./deploy/deploy-eventbridge.sh [选项]

  --region REGION             部署区域，可重复。默认 us-east-1 和 us-west-2。
  --stack-name NAME           每个区域的 CloudFormation 堆栈名。
  --env-file PATH             Rust 服务读取的 .env 文件。默认是项目根目录的 .env。
  --role-name NAME             Rust 服务的 EC2 IAM 角色。默认使用本机实例角色。
  --profile PROFILE            用指定 AWS CLI 配置部署，需同时指定 --role-name。
  --alarm-topic REGION=ARN     接收 CloudWatch 告警的现有 SNS 主题，可按区域重复。
  --security-hub              为本次指定区域接入 Security Hub V2 发现。
  --restart-unit NAME.service  部署后重启指定的 systemd 服务。
  -h, --help                   显示帮助。
EOF
}

fail() {
  printf '错误：%s\n' "$*" >&2
  exit 1
}

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
stack_name=security-monitor-events
env_file=$project_dir/.env
role_name=''
profile=''
restart_unit=''
security_hub=false
regions=()
declare -A topics=()

while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --security-hub)
      security_hub=true
      shift
      continue
      ;;
    --region|--stack-name|--env-file|--role-name|--profile|--alarm-topic|--restart-unit)
      [[ $# -ge 2 && -n $2 && $2 != --* ]] || fail "$1 缺少参数"
      ;;
    *) fail "未知参数 $1" ;;
  esac
  case "$1" in
    --region)
      [[ $2 =~ ^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$ ]] || fail "区域无效 $2"
      if [[ " ${regions[*]} " != *" $2 "* ]]; then
        regions+=("$2")
      fi
      ;;
    --stack-name) stack_name=$2 ;;
    --env-file) env_file=$2 ;;
    --role-name) role_name=$2 ;;
    --profile) profile=$2 ;;
    --alarm-topic)
      region=${2%%=*}
      topic=${2#*=}
      [[ $region =~ ^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$ &&
         $topic =~ ^arn:aws(-[a-z-]+)?:sns:${region}:[0-9]{12}:[A-Za-z0-9_-]+$ ]] ||
        fail "SNS 主题必须使用 REGION=ARN，且位于指定区域并为标准主题"
      topics[$region]=$topic
      ;;
    --restart-unit) restart_unit=$2 ;;
  esac
  shift 2
done

if (( ${#regions[@]} == 0 )); then
  regions=(us-east-1 us-west-2)
fi
[[ $stack_name =~ ^[A-Za-z][A-Za-z0-9-]{0,79}$ ]] || fail "堆栈名无效（最多 80 字符）"
if [[ -n $profile && -z $role_name ]]; then
  fail "--profile 需要同时指定 Rust 服务的 --role-name"
fi
if [[ -n $restart_unit ]]; then
  [[ $restart_unit =~ ^[A-Za-z0-9_.@-]+\.service$ && $restart_unit != -* ]] ||
    fail "systemd 服务名无效"
  command -v systemctl >/dev/null || fail "需要 systemctl"
fi
for region in "${!topics[@]}"; do
  [[ " ${regions[*]} " == *" $region "* ]] || fail "SNS 主题所在区域 $region 未加入部署"
done
command -v aws >/dev/null || fail "需要 AWS CLI v2"
command -v python3 >/dev/null || fail "需要 Python 3 更新 .env"

update_env() {
  python3 - "$env_file" "$security_hub" "$@" <<'PY'
import fcntl
import os
from pathlib import Path
import re
import shlex
import sys
from tempfile import NamedTemporaryFile

path = Path(sys.argv[1]).resolve()
# Lock the directory so concurrent merges still work across an atomic replace.
directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
fcntl.flock(directory_fd, fcntl.LOCK_EX)
region = r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+"
queue = rf"https://sqs\.{region}\.amazonaws\.com(?:\.cn)?/[0-9]{{12}}/[A-Za-z0-9_.-]+"
patterns = {
    "MONITOR_MODE": "aws",
    "MONITOR_TOKEN": None,
    "MONITOR_AWS_REGIONS": region,
    "MONITOR_SECURITY_HUB_REGIONS": region,
    "EVENTBRIDGE_QUEUE_URLS": queue,
}
lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
values = {}
positions = {}
for index, line in enumerate(lines):
    match = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$", line)
    if not match or match[1] not in patterns:
        continue
    key, value = match.groups()
    if key in values:
        sys.exit(f"{path} 中 {key} 重复定义")
    try:
        values[key] = " ".join(shlex.split(value, comments=True))
    except ValueError:
        sys.exit(f"{path} 中 {key} 的引号格式无效")
    positions[key] = index

if values.get("MONITOR_MODE") != "aws" or len(values.get("MONITOR_TOKEN", "")) < 32:
    sys.exit(f"请先在 {path} 配置 MONITOR_MODE=aws 和至少 32 字符的 MONITOR_TOKEN")

updates = {
    "MONITOR_AWS_REGIONS": sys.argv[4].split(","),
    "EVENTBRIDGE_QUEUE_URLS": sys.argv[5:],
}
if sys.argv[2] == "true":
    updates["MONITOR_SECURITY_HUB_REGIONS"] = sys.argv[4].split(",")
for key, additions in updates.items():
    existing = [value.strip() for value in values.get(key, "").split(",") if value.strip()]
    merged = list(dict.fromkeys(existing + additions))
    if not all(re.fullmatch(patterns[key], value) for value in merged):
        sys.exit(f"{path} 中 {key} 格式无效")
    if sys.argv[3] == "update":
        line = f"{key}={','.join(merged)}\n"
        if key in positions:
            lines[positions[key]] = line
        else:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(line)

if sys.argv[3] == "update":
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as out:
        temp_path = Path(out.name)
        try:
            out.writelines(lines)
            out.close()
            os.replace(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)
os.close(directory_fd)
PY
}

[[ -f $env_file ]] || fail "找不到 $env_file，请先配置 Rust 的 AWS 模式"
region_list=$(IFS=,; printf '%s' "${regions[*]}")
update_env check "$region_list"

aws_args=(--no-cli-pager)
if [[ -n $profile ]]; then
  aws_args+=(--profile "$profile")
else
  unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY \
    AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN \
    AWS_ROLE_SESSION_NAME AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
  export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
  export AWS_EC2_METADATA_DISABLED=false AWS_EC2_METADATA_V1_DISABLED=true
fi

identity=$(aws "${aws_args[@]}" --region "${regions[0]}" sts get-caller-identity \
  --query '[Account, Arn]' --output text)
read -r account caller <<< "$identity"
[[ $account =~ ^[0-9]{12}$ ]] || fail "无法识别部署账户"
if [[ -z $role_name ]]; then
  [[ $caller =~ ^arn:[^:]+:sts::${account}:assumed-role/([^/]+)/[^/]+$ ]] ||
    fail "无法从部署身份识别实例角色，请传入 --role-name"
  role_name=${BASH_REMATCH[1]}
fi
[[ $role_name =~ ^[A-Za-z0-9_+=,.@-]{1,64}$ ]] || fail "IAM 角色名无效"

printf '部署账户 %s，Rust 角色 %s，区域 %s\n' "$account" "$role_name" "$region_list"
queues=()
for region in "${regions[@]}"; do
  parameters=("RuntimeRoleName=$role_name")
  if [[ $security_hub == true ]]; then
    parameters+=("ForwardSecurityHubFindings=true")
  fi
  if [[ -n ${topics[$region]-} ]]; then
    parameters+=("AlarmTopicArn=${topics[$region]}")
  fi
  printf '[%s] 正在部署 CloudFormation 堆栈 %s。\n' "$region" "$stack_name"
  aws "${aws_args[@]}" --region "$region" cloudformation deploy \
    --template-file "$project_dir/deploy/eventbridge-sqs.json" \
    --stack-name "$stack_name" \
    --capabilities CAPABILITY_NAMED_IAM \
    --parameter-overrides "${parameters[@]}" \
    --no-fail-on-empty-changeset
  queue_url=$(aws "${aws_args[@]}" --region "$region" cloudformation describe-stacks \
    --stack-name "$stack_name" \
    --query "Stacks[0].Outputs[?OutputKey=='EventQueueUrl'].OutputValue | [0]" --output text)
  [[ $queue_url =~ ^https://sqs\.${region}\.amazonaws\.com(\.cn)?/${account}/[A-Za-z0-9_.-]+$ ]] ||
    fail "无法从 $region 的堆栈读取主队列 URL"
  queues+=("$queue_url")
  printf '[%s] 部署完成，已读取主队列地址。\n' "$region"
done

update_env update "$region_list" "${queues[@]}"
printf '已将事件队列和区域写入 %s。\n' "$env_file"
if [[ -n $restart_unit ]]; then
  systemctl restart "$restart_unit"
else
  printf '请重启 Rust 服务加载队列。在项目目录运行 cargo run --locked --manifest-path backend/Cargo.toml。\n'
fi
