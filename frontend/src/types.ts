export type Source = 'cloudtrail' | 'guardduty' | 'securityhub'
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
export type EventStatus = 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED' | 'RECORDED'
export type CheckStatus =
  | 'PASS'
  | 'FAIL'
  | 'REVIEW'
  | 'UNKNOWN'
  | 'NA'
  | 'SKIP'
  | 'EXEMPT'
  | 'PENDING'

export interface SecurityEvent {
  id: string
  source_id: string
  source: Source
  title: string
  service: string
  summary: string
  severity: Severity
  status: EventStatus
  account: string
  region: string
  time: string
  updated_at: string
  actor: string
  ip: string
  channel: string
  error_code: string
  evidence: Record<string, unknown>
}

export interface EventPage {
  items: SecurityEvent[]
  total: number
}
export interface Trend {
  date: string
  cloudtrail: number
  guardduty: number
  securityhub: number
}
export type OverviewFilter = 'all' | 'alerts' | 'high' | 'medium' | 'cloudtrail'

export interface OverviewData {
  days: number
  alerts: number
  high: number
  medium: number
  audit_events: number
  trend: Trend[]
  recent_filter: OverviewFilter
  recent: SecurityEvent[]
  baseline: {
    total: number
    counts: Partial<Record<CheckStatus, number>>
    generated_at: string | null
  }
  snapshot_at: string | null
}

export interface Job {
  running: boolean
  started_at: string | null
  finished_at: string | null
  error: string | null
}
export interface IntegrationScope {
  count?: number
  complete: boolean
  warnings: string[]
}
export interface Trail {
  name: string
  region: string
  bucket: string
  multi_region: boolean
  logging: boolean | null
  delivered_at: string
  error: string
}
export interface IntegrationsData {
  mode: 'demo' | 'aws'
  regions: string[]
  security_hub_regions: string[]
  queues: {
    name: string
    region: string
    status: {
      checked_at: string
      received: number
      rejected: number
      error: string | null
    } | null
  }[]
  athena: {
    database: string
    table: string
    workgroup: string
    region: string
    date_partition: string | null
  } | null
  sync: {
    account: string
    finished_at: string
    trails: Trail[]
    security_hub?: (IntegrationScope & { region: string })[]
    scopes: {
      region: string
      cloudtrail: IntegrationScope
      guardduty: IntegrationScope
      trail_warnings: string[]
    }[]
  } | null
  sync_job: Job
  retention_days: number
  refresh_seconds: number
}

export type CredentialReport =
  | {
      status: 'ready'
      generated_at: string
      columns: string[]
      users: Record<string, string>[]
    }
  | { status: 'not_present' | 'expired' | 'in_progress' }

export interface AccessKey {
  suffix: string
  status: string
  created_at: string
}

export interface Control {
  id: string
  title: string
  wa: string
  severity: Severity
  requirement: string
  remediation: string
  status: CheckStatus
  records: number
}
export interface Manual {
  id: string
  title: string
  wa: string
  requirement: string
}
export interface BaselineData {
  controls: Control[]
  manual: Manual[]
  counts: Partial<Record<CheckStatus, number>>
  generated_at: string | null
  scope: {
    accounts?: {
      account?: string
      scanned_regions?: string[]
      incomplete?: boolean
    }[]
  } | null
  job: Job
}
export interface CheckResult {
  account: string
  region: string
  resource: string
  status: CheckStatus
  checked_at: string
  evidence: Record<string, unknown>
  original_status?: string
  exception?: Record<string, unknown>
}
export interface AuditRow {
  time: string
  event_name: string
  service: string
  account: string
  region: string
  actor: string
  ip: string
  error_code: string
  event_id: string
}
export interface AuditResult {
  rows: AuditRow[]
  truncated: boolean
  scanned_bytes: number | null
  query_id: string | null
  warnings: string[]
}

export interface AthenaJob {
  id: string
  status:
    | 'QUEUED'
    | 'RUNNING'
    | 'FETCHING'
    | 'SUCCEEDED'
    | 'FAILED'
    | 'CANCELLED'
  created_at: string
  updated_at: string
  query_id: string | null
  result: AuditResult | null
  error: string | null
}
