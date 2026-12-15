import { Database, Download, FileClock, Search } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { ApiError, api, download } from './api'
import {
  Details,
  Drawer,
  Empty,
  LoaderButtonIcon,
  Notice,
  Pill,
  dateTime,
} from './components'
import { PageHeading } from './monitor'
import type {
  AthenaJob,
  AuditResult,
  AuditRow,
  IntegrationsData,
} from './types'

const jobLabels = {
  QUEUED: ['PENDING', '排队中'],
  RUNNING: ['CONFIGURED', '查询运行中'],
  FETCHING: ['CONFIGURED', '读取结果中'],
  SUCCEEDED: ['PASS', '已完成'],
  FAILED: ['FAIL', '失败'],
  CANCELLED: ['REVIEW', '已取消'],
}

function jobPending(job: AthenaJob) {
  return ['QUEUED', 'RUNNING', 'FETCHING'].includes(job.status)
}

function useAthenaJob(id: string | null) {
  const [job, setJob] = useState<AthenaJob>()
  const [failure, setFailure] = useState<{
    id: string
    message: string
    terminal: boolean
  }>()
  useEffect(() => {
    if (!id) return
    const controller = new AbortController()
    let timer: number | undefined
    async function poll() {
      try {
        const result = await api<AthenaJob>(`/audit/jobs/${id}`, {
          signal: controller.signal,
        })
        if (controller.signal.aborted) return
        setJob(result)
        setFailure(undefined)
        if (!jobPending(result)) return
      } catch (cause) {
        if (controller.signal.aborted || !id) return
        const terminal =
          cause instanceof ApiError && [401, 404].includes(cause.status)
        setFailure({ id, message: (cause as Error).message, terminal })
        if (terminal) return
      }
      timer = window.setTimeout(poll, 2000)
    }
    void poll()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [id])
  return {
    job: job?.id === id ? job : undefined,
    failure: failure?.id === id ? failure : undefined,
  }
}

function AthenaJobStatus({
  id,
  job,
  failure,
}: {
  id: string
  job?: AthenaJob
  failure?: string
}) {
  const active = job && jobPending(job)
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    if (!active) return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [active])
  const [kind, label] = job
    ? jobLabels[job.status]
    : ['PENDING', failure ? '状态不可用' : '读取任务状态']
  const elapsed = job
    ? Math.max(
        0,
        Math.floor(
          ((active ? now : Date.parse(job.updated_at)) -
            Date.parse(job.created_at)) /
            1000,
        ),
      )
    : 0
  return (
    <div className="audit-job">
      <div className="audit-job-header">
        <strong>Athena 查询任务</strong>
        <span role="status">
          <Pill kind={kind}>{label}</Pill>
        </span>
        {job && (
          <span>
            {active ? '已等待' : '用时'} {Math.floor(elapsed / 60)} 分{' '}
            {elapsed % 60} 秒
          </span>
        )}
      </div>
      <p className="mono">Job ID {id}</p>
      {job?.query_id && <p className="mono">Query ID {job.query_id}</p>}
      {active && <p>可切换页面，任务会在后台继续运行。</p>}
      {(failure || job?.error) && (
        <Notice warning={active}>{failure || job?.error}</Notice>
      )}
    </div>
  )
}

function utcDate(daysAgo = 0) {
  const date = new Date()
  date.setUTCDate(date.getUTCDate() - daysAgo)
  return date.toISOString().slice(0, 10)
}

function csv(result: AuditResult) {
  const columns: (keyof AuditRow)[] = [
    'time',
    'event_name',
    'service',
    'account',
    'region',
    'actor',
    'ip',
    'error_code',
    'event_id',
  ]
  const cell = (value: string) =>
    `"${(/^[\s]*[=+\-@]|^[\t\r\n]/.test(value) ? "'" + value : value).replaceAll('"', '""')}"`
  const lines = [
    columns.join(','),
    ...result.rows.map((row) => columns.map((key) => cell(row[key])).join(',')),
  ]
  download(
    'cloudtrail-audit.csv',
    new Blob(['\uFEFF', lines.join('\r\n')], {
      type: 'text/csv;charset=utf-8',
    }),
  )
}

export function AuditPage({
  integrations,
}: {
  integrations: IntegrationsData
}) {
  const jobKey = `aws-security-monitor-athena-job-${integrations.mode}`
  const [jobId, setJobId] = useState(() => sessionStorage.getItem(jobKey))
  const [mode, setMode] = useState<'history' | 'athena'>(() =>
    jobId ? 'athena' : 'history',
  )
  const [from, setFrom] = useState(utcDate(6))
  const [to, setTo] = useState(utcDate())
  const [eventName, setEventName] = useState('')
  const [account, setAccount] = useState('')
  const [region, setRegion] = useState('')
  const [errorsOnly, setErrorsOnly] = useState(false)
  const [limit, setLimit] = useState(100)
  const [historyResult, setHistoryResult] = useState<AuditResult>()
  const [selected, setSelected] = useState<AuditRow>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const { job, failure } = useAthenaJob(jobId)
  const waiting =
    mode === 'athena' &&
    jobId !== null &&
    !failure?.terminal &&
    (!job || jobPending(job))
  const result = mode === 'athena' ? job?.result : historyResult
  async function query(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending || waiting) return
    setPending(true)
    setError('')
    if (mode === 'history') setHistoryResult(undefined)
    try {
      const options = {
        method: 'POST',
        body: JSON.stringify({
          mode,
          from,
          to,
          event_name: eventName,
          account,
          region,
          errors_only: errorsOnly,
          limit,
        }),
      }
      if (mode === 'athena') {
        const created = await api<AthenaJob>('/audit', options)
        sessionStorage.setItem(jobKey, created.id)
        setJobId(created.id)
      } else {
        setHistoryResult(await api<AuditResult>('/audit', options))
      }
    } catch (cause) {
      setError((cause as Error).message)
    } finally {
      setPending(false)
    }
  }
  return (
    <>
      <PageHeading
        title="审计查询"
        description="查询 CloudTrail 近期管理事件，或通过 Athena 审计 S3 中的 Trail 日志。"
      />
      <section className="card audit-form-card">
        <div className="card-heading">
          <div>
            <h2>查询来源</h2>
            <p>日期按 UTC 计算，包含结束日</p>
          </div>
        </div>
        <div className="mode-tabs" role="group" aria-label="查询来源">
          <button
            className={mode === 'history' ? 'active' : ''}
            aria-pressed={mode === 'history'}
            disabled={pending}
            onClick={() => {
              setMode('history')
              setSelected(undefined)
              setError('')
              setRegion('')
            }}
          >
            <FileClock size={17} />
            CloudTrail 事件历史
          </button>
          <button
            className={mode === 'athena' ? 'active' : ''}
            aria-pressed={mode === 'athena'}
            disabled={pending}
            onClick={() => {
              setMode('athena')
              setSelected(undefined)
              setError('')
              setRegion('')
            }}
          >
            <Database size={17} />
            Athena Trail 日志
          </button>
        </div>
        {mode === 'athena' && !integrations.athena && (
          <Notice warning>
            请在服务端配置 Athena 数据库、日志表和工作组。
          </Notice>
        )}
        <form className="audit-form" onSubmit={query}>
          <div className="form-grid">
            <label>
              开始日期
              <input
                required
                type="date"
                value={from}
                min={mode === 'history' ? utcDate(89) : undefined}
                max={to || utcDate()}
                onChange={(event) => setFrom(event.target.value)}
              />
            </label>
            <label>
              结束日期
              <input
                required
                type="date"
                value={to}
                min={from}
                max={utcDate()}
                onChange={(event) => setTo(event.target.value)}
              />
            </label>
            <label>
              事件名称
              <input
                maxLength={100}
                placeholder="例如 RunInstances"
                value={eventName}
                onChange={(event) => setEventName(event.target.value)}
              />
            </label>
            <label>
              AWS 账户
              <input
                maxLength={12}
                inputMode="numeric"
                pattern="[0-9]{12}"
                placeholder="12 位账户 ID"
                value={account}
                onChange={(event) => setAccount(event.target.value)}
              />
            </label>
            <label>
              AWS 区域
              {mode === 'history' && integrations.mode !== 'demo' ? (
                <select
                  value={region}
                  onChange={(event) => setRegion(event.target.value)}
                >
                  <option value="">全部已配置区域</option>
                  {integrations.regions.map((item) => (
                    <option key={item}>{item}</option>
                  ))}
                </select>
              ) : (
                <input
                  placeholder="例如 us-east-1"
                  value={region}
                  onChange={(event) => setRegion(event.target.value)}
                />
              )}
            </label>
            <label>
              最多返回
              <select
                value={limit}
                onChange={(event) => setLimit(Number(event.target.value))}
              >
                {[50, 100, 250, 500].map((count) => (
                  <option key={count} value={count}>
                    {count} 条
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="form-footer">
            <label className="checkbox">
              <input
                type="checkbox"
                checked={errorsOnly}
                onChange={(event) => setErrorsOnly(event.target.checked)}
              />
              仅含错误的事件
            </label>
            <button
              className="button button-primary"
              disabled={
                pending ||
                waiting ||
                (mode === 'athena' && !integrations.athena)
              }
            >
              {pending || waiting ? <LoaderButtonIcon /> : <Search size={17} />}
              {waiting
                ? '等待查询完成'
                : pending
                  ? mode === 'athena'
                    ? '提交中'
                    : '查询中'
                  : '运行查询'}
            </button>
          </div>
        </form>
      </section>
      {error && <Notice>{error}</Notice>}
      <section className="card">
        <div className="card-heading">
          <div>
            <h2>查询结果</h2>
            <p>
              {result
                ? `${result.rows.length} 条记录${result.scanned_bytes === null ? '' : ` · 已扫描 ${(result.scanned_bytes / 2 ** 20).toFixed(2)} MiB`}${result.truncated ? ' · 结果已截断' : ''}`
                : '查看操作主体、区域和错误代码'}
            </p>
          </div>
          <button
            className="button button-secondary small-button"
            disabled={!result?.rows.length}
            onClick={() => result && csv(result)}
          >
            <Download size={16} />
            导出 CSV
          </button>
        </div>
        {mode === 'athena' && jobId && (
          <AthenaJobStatus id={jobId} job={job} failure={failure?.message} />
        )}
        {result?.warnings.map((warning) => (
          <div className="inset-notice" key={warning}>
            <Notice warning>{warning}</Notice>
          </div>
        ))}
        {result?.rows.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>事件名称</th>
                  <th>时间 (UTC)</th>
                  <th>账户 / 区域</th>
                  <th>操作主体</th>
                  <th>错误代码</th>
                </tr>
              </thead>
              <tbody>
                {result.rows.map((row, i) => (
                  <tr key={`${row.event_id}-${i}`}>
                    <td>
                      <button
                        className="table-title"
                        onClick={() => setSelected(row)}
                      >
                        {row.event_name}
                      </button>
                      <small>{row.service}</small>
                    </td>
                    <td className="mono">{dateTime(row.time)}</td>
                    <td className="mono">
                      {row.account || '—'}
                      <small>{row.region}</small>
                    </td>
                    <td className="max-cell" title={row.actor}>
                      {row.actor || '—'}
                    </td>
                    <td>
                      {row.error_code ? (
                        <Pill kind="FAIL" dot={false}>
                          {row.error_code}
                        </Pill>
                      ) : (
                        '—'
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty
            loading={pending || waiting}
            title={result ? '没有匹配事件' : '还没有查询结果'}
            description={
              result
                ? '可以调整日期或筛选条件。'
                : jobId && mode === 'athena'
                  ? undefined
                  : '选择查询来源和日期后运行查询。'
            }
          />
        )}
      </section>
      {selected && (
        <Drawer
          title={selected.event_name}
          subtitle={selected.service}
          close={() => setSelected(undefined)}
        >
          <Details
            items={[
              ['时间 (UTC)', dateTime(selected.time)],
              ['账户', selected.account],
              ['区域', selected.region],
              ['操作主体', selected.actor],
              ['源 IP', selected.ip],
              ['错误代码', selected.error_code],
              ['事件 ID', selected.event_id],
            ]}
          />
        </Drawer>
      )}
    </>
  )
}
