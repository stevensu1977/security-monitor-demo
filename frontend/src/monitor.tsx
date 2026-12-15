import {
  Activity,
  ArrowDownRight,
  ArrowRight,
  CalendarDays,
  Database,
  FileClock,
  Filter,
  Radar,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  Waypoints,
} from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { useResource } from './api'
import {
  ChartLegend,
  Details,
  Empty,
  EventsTable,
  Notice,
  Pagination,
  Pill,
  TrendChart,
  dateTime,
  severityNames,
  sourceNames,
  statusNames,
} from './components'
import type {
  EventPage,
  IntegrationsData,
  OverviewData,
  OverviewFilter,
  SecurityEvent,
} from './types'

export function PageHeading({
  title,
  description,
  actions,
}: {
  title: string
  description?: string
  actions?: ReactNode
}) {
  return (
    <div className="page-heading">
      <div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  )
}

export function sourceSummary(integration: IntegrationsData) {
  const scopes = integration.sync?.scopes || []
  const cloudtrail =
    scopes.length &&
    scopes.every(
      (scope) => scope.cloudtrail.complete && !scope.trail_warnings.length,
    )
      ? 'CONNECTED'
      : scopes.length
        ? 'REVIEW'
        : 'PENDING'
  const guardduty =
    scopes.length && scopes.every((scope) => scope.guardduty.complete)
      ? 'CONNECTED'
      : scopes.length
        ? 'REVIEW'
        : 'PENDING'
  const hubRegions = integration.security_hub_regions || []
  const hubScopes = (integration.sync?.security_hub || []).filter(({ region }) =>
    hubRegions.includes(region),
  )
  const securityHub = hubRegions.length === 0
    ? 'UNCONFIGURED'
    : hubScopes.some((scope) => !scope.complete)
      ? 'REVIEW'
      : hubScopes.length === hubRegions.length
        ? 'CONNECTED'
        : 'PENDING'
  const eventbridge = !integration.queues.length
    ? 'UNCONFIGURED'
    : integration.queues.every(
          (queue) =>
            queue.status && !queue.status.error && !queue.status.rejected,
        )
      ? 'CONNECTED'
      : integration.queues.some(
            (queue) => queue.status?.error || queue.status?.rejected,
          )
        ? 'REVIEW'
        : 'PENDING'
  return [
    {
      name: 'CloudTrail',
      description: '管理事件与 Trail 状态',
      icon: FileClock,
      color: 'blue',
      status: cloudtrail,
    },
    {
      name: 'EventBridge',
      description: '事件转发与 SQS 接收',
      icon: Waypoints,
      color: 'purple',
      status: eventbridge,
    },
    {
      name: 'GuardDuty',
      description: '威胁检测与调查发现',
      icon: Radar,
      color: 'orange',
      status: guardduty,
    },
    {
      name: 'Security Hub',
      description: '安全发现与暴露风险',
      icon: Shield,
      color: 'purple',
      status: securityHub,
    },
    {
      name: 'Athena',
      description: 'Trail 日志历史查询',
      icon: Database,
      color: 'teal',
      status: integration.athena ? 'CONFIGURED' : 'UNCONFIGURED',
    },
  ]
}

const sourceStatuses: Record<string, string> = {
  CONNECTED: '已连接',
  CONFIGURED: '已配置',
  REVIEW: '需检查',
  PENDING: '待同步',
  UNCONFIGURED: '未配置',
}

function RangeSelector({
  days,
  setDays,
}: {
  days: number
  setDays: (days: number) => void
}) {
  return (
    <div className="segmented" aria-label="统计时段">
      <CalendarDays size={15} />
      {[
        [1, '24 小时'],
        [7, '7 天'],
        [30, '30 天'],
      ].map(([value, label]) => (
        <button
          key={value}
          className={days === value ? 'active' : ''}
          aria-pressed={days === value}
          onClick={() => setDays(Number(value))}
        >
          {label}
        </button>
      ))}
    </div>
  )
}

export function Dashboard({
  integrations,
  select,
  revision,
  days,
  setDays,
}: {
  integrations: IntegrationsData
  select: (event: SecurityEvent) => void
  revision: number
  days: number
  setDays: (days: number) => void
}) {
  const [recentFilter, setRecentFilter] = useState<OverviewFilter>('all')
  const overviewPath =
    `/overview?days=${days}` +
    (recentFilter === 'all' ? '' : `&recent_filter=${recentFilter}`)
  const { data, error, loading } = useResource<OverviewData>(
    overviewPath,
    revision,
    20000,
  )
  const baselineScore = data?.baseline.generated_at
    ? `${Math.round(((data.baseline.counts.PASS || 0) / data.baseline.total) * 100)}%`
    : '—'
  const stats = [
    {
      title: '未处置告警',
      filter: 'alerts',
      value: data?.alerts,
      note: '待处理及处理中',
      icon: ShieldAlert,
      color: 'orange',
    },
    {
      title: '高危与严重',
      filter: 'high',
      value: data?.high,
      note: '未处置高危事件',
      icon: Activity,
      color: 'red',
    },
    {
      title: '中危事件',
      filter: 'medium',
      value: data?.medium,
      note: '待处理及处理中',
      icon: TriangleAlert,
      color: 'orange',
    },
    {
      title: 'CloudTrail 事件',
      filter: 'cloudtrail',
      value: data?.audit_events,
      note: '当前时段采集总数',
      icon: FileClock,
      color: 'blue',
    },
    {
      title: '基线检查通过率',
      filter: null,
      value: baselineScore,
      note: data?.baseline.generated_at
        ? `${data.baseline.counts.PASS || 0} / ${data.baseline.total} 项控制通过`
        : '等待首次扫描',
      icon: ShieldCheck,
      color: 'teal',
    },
  ] as const
  const selectedMetric = stats.find(({ filter }) => filter === recentFilter)
  const recent =
    data?.days === days && data.recent_filter === recentFilter
      ? data.recent
      : undefined
  return (
    <>
      <PageHeading
        title="安全态势概览"
        description="查看威胁发现、操作审计与 AWS 配置基线。"
        actions={<RangeSelector days={days} setDays={setDays} />}
      />
      {error && <Notice>{error.message}</Notice>}
      <div className="metric-grid">
        {stats.map(({ title, filter, value, note, icon: Icon, color }) => {
          const content = (
            <>
              <span className="metric-top">
                <span>{title}</span>
                <span className={`icon-tile tile-${color}`}>
                  <Icon size={18} />
                </span>
              </span>
              <strong>
                {typeof value === 'number'
                  ? value.toLocaleString()
                  : (value ?? '—')}
              </strong>
              <small>{note}</small>
            </>
          )
          return filter ? (
            <button
              type="button"
              className="card metric-card metric-filter"
              key={title}
              aria-pressed={recentFilter === filter}
              aria-controls="overview-recent-events"
              onClick={() =>
                setRecentFilter((active) => (active === filter ? 'all' : filter))
              }
            >
              {content}
            </button>
          ) : (
            <article className="card metric-card" key={title}>
              {content}
            </article>
          )
        })}
      </div>
      <div className="overview-grid">
        <section className="card trend-card">
          <div className="card-heading">
            <div>
              <h2>事件趋势</h2>
              <p>{days === 1 ? '按小时' : '按日'}统计 · UTC</p>
            </div>
            <ChartLegend />
          </div>
          {data?.trend.length ? (
            <TrendChart points={data.trend} />
          ) : (
            <Empty loading={loading} title="暂无趋势数据" />
          )}
        </section>
        <section className="card sources-card">
          <div className="card-heading">
            <div>
              <h2>数据源</h2>
              <p>采集和查询状态</p>
            </div>
            <Activity size={18} className="muted-icon" />
          </div>
          <div className="sources-list">
            {sourceSummary(integrations).map(
              ({ name, description, icon: Icon, color, status }) => (
                <div className="source-row" key={name}>
                  <span className={`icon-tile tile-${color}`}>
                    <Icon size={17} />
                  </span>
                  <div>
                    <strong>{name}</strong>
                    <small>{description}</small>
                  </div>
                  <Pill kind={status}>{sourceStatuses[status]}</Pill>
                </div>
              ),
            )}
          </div>
          <a className="card-footer-link" href="#integrations">
            查看集成状态 <ArrowRight size={15} />
          </a>
        </section>
      </div>
      <section className="card" id="overview-recent-events">
        <div className="card-heading">
          <div>
            <h2>最新安全事件</h2>
            <p aria-live="polite">
              {selectedMetric ? `${selectedMetric.title} · ` : ''}
              按最近更新时间排序
            </p>
          </div>
          <div className="overview-event-actions">
            {selectedMetric && (
              <button
                type="button"
                className="button button-ghost small-button"
                onClick={() => setRecentFilter('all')}
              >
                清除筛选
              </button>
            )}
            <a className="button button-secondary small-button" href="#events">
              全部事件 <ArrowRight size={15} />
            </a>
          </div>
        </div>
        <EventsTable
          events={recent || []}
          select={select}
          loading={!recent && !error}
        />
      </section>
    </>
  )
}

const eventChannels = ['EventBridge', 'CloudTrail API', 'GuardDuty API', 'Security Hub API']

export function EventsPage({
  select,
  revision,
  initialChannel,
  initialSource,
}: {
  select: (event: SecurityEvent) => void
  revision: number
  initialChannel: string
  initialSource: string
}) {
  const [search, setSearch] = useState('')
  const [source, setSource] = useState(
    Object.hasOwn(sourceNames, initialSource) ? initialSource : '',
  )
  const [channel, setChannel] = useState(
    eventChannels.includes(initialChannel) ? initialChannel : '',
  )
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const [days, setDays] = useState('7')
  const [page, setPage] = useState(0)
  const size = 15
  const path = useMemo(() => {
    const params = new URLSearchParams({
      days,
      limit: String(size),
      offset: String(page * size),
    })
    for (const [key, value] of Object.entries({
      search,
      source,
      channel,
      severity,
      status,
    }))
      if (value) params.set(key, value)
    return `/events?${params.toString()}`
  }, [page, days, search, source, channel, severity, status])
  const { data, error, loading } = useResource<EventPage>(path, revision, 20000)
  const reset = () => {
    setSearch('')
    setSource('')
    setChannel('')
    setSeverity('')
    setStatus('')
    setDays('7')
    setPage(0)
  }
  return (
    <>
      <PageHeading
        title="安全事件"
        description="按来源与风险筛选事件，在详情中记录处置状态。"
      />
      {error && <Notice>{error.message}</Notice>}
      <section className="card">
        <div className="card-heading">
          <div>
            <h2>事件列表</h2>
            <p>显示本控制台已采集的事件</p>
          </div>
          <span className="muted-icon">
            <Filter size={18} />
          </span>
        </div>
        <div className="filter-bar">
          <label className="search-field">
            <Search size={17} />
            <input
              aria-label="搜索事件"
              placeholder="搜索事件、账户或资源"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                setPage(0)
              }}
            />
          </label>
          <select
            aria-label="事件来源"
            value={source}
            onChange={(e) => {
              setSource(e.target.value)
              setPage(0)
            }}
          >
            <option value="">全部来源</option>
            {Object.entries(sourceNames).map(([value, label]) => (
              <option value={value} key={value}>{label}</option>
            ))}
          </select>
          <select
            aria-label="采集渠道"
            value={channel}
            onChange={(e) => {
              setChannel(e.target.value)
              setPage(0)
            }}
          >
            <option value="">全部采集渠道</option>
            {eventChannels.map((item) => (
              <option key={item}>{item}</option>
            ))}
          </select>
          <select
            aria-label="事件严重性"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value)
              setPage(0)
            }}
          >
            <option value="">全部级别</option>
            {Object.entries(severityNames).map(([key, label]) => (
              <option key={key} value={key}>
                {label}
              </option>
            ))}
          </select>
          <select
            aria-label="事件状态"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value)
              setPage(0)
            }}
          >
            <option value="">全部状态</option>
            {['OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'RECORDED'].map((key) => (
              <option key={key} value={key}>
                {statusNames[key]}
              </option>
            ))}
          </select>
          <select
            aria-label="事件时间范围"
            value={days}
            onChange={(e) => {
              setDays(e.target.value)
              setPage(0)
            }}
          >
            <option value="1">近 24 小时</option>
            <option value="7">近 7 天</option>
            <option value="30">近 30 天</option>
            <option value="90">近 90 天</option>
          </select>
          <button className="button button-ghost" onClick={reset}>
            重置
          </button>
        </div>
        <EventsTable
          events={data?.items || []}
          select={select}
          loading={loading}
        />
        <Pagination
          page={page}
          setPage={setPage}
          total={data?.total || 0}
          size={size}
        />
      </section>
    </>
  )
}

export function IntegrationsPage({
  data,
  sync,
}: {
  data: IntegrationsData
  sync: () => void
}) {
  const sources = sourceSummary(data)
  const hubRegions = data.security_hub_regions || []
  const hubScopes = (data.sync?.security_hub || []).filter(({ region }) =>
    hubRegions.includes(region),
  )
  return (
    <>
      <PageHeading
        title="集成设置"
        description="查看 AWS 数据源、采集范围和 Trail 日志交付。"
      />
      {data.sync_job.error && <Notice>{data.sync_job.error}</Notice>}
      <div className="integration-grid">
        {sources.map(({ name, description, icon: Icon, color, status }) => (
          <section className="card integration-card" key={name}>
            <div className="integration-title">
              <span className={`icon-tile tile-${color}`}>
                <Icon size={21} />
              </span>
              <div>
                <h2>{name}</h2>
                <p>{description}</p>
              </div>
              <Pill kind={status}>{sourceStatuses[status]}</Pill>
            </div>
            {name === 'CloudTrail' && (
              <Details
                items={[
                  ['查询账户', data.sync?.account],
                  ['扫描区域', data.regions.join(', ')],
                  ['最近同步 (UTC)', dateTime(data.sync?.finished_at)],
                  ['本地事件保留', `${data.retention_days} 天`],
                ]}
              />
            )}
            {name === 'EventBridge' &&
              (data.queues.length ? (
                data.queues.map((queue) => (
                  <div
                    className="queue-info"
                    key={`${queue.region}:${queue.name}`}
                  >
                    <Details
                      items={[
                        ['SQS 队列', queue.name],
                        ['区域', queue.region],
                        [
                          '本次运行接收 / 解析失败',
                          queue.status
                            ? `${queue.status.received} / ${queue.status.rejected}`
                            : '待接收',
                        ],
                        ['最近轮询 (UTC)', dateTime(queue.status?.checked_at)],
                      ]}
                    />
                    {queue.status?.error && (
                      <Notice>{queue.status.error}</Notice>
                    )}
                  </div>
                ))
              ) : (
                <p className="integration-message">
                  配置 EVENTBRIDGE_QUEUE_URLS 后开始接收规则投递。
                </p>
              ))}
            {name === 'EventBridge' && data.queues.length > 0 && (
              <a
                className="button button-secondary small-button queue-events-link"
                href="#events?channel=EventBridge"
              >
                查看接收事件 <ArrowRight size={15} />
              </a>
            )}
            {name === 'GuardDuty' && (
              <Details
                items={[
                  ['查询账户', data.sync?.account],
                  ['扫描区域', data.regions.join(', ')],
                  [
                    '未归档发现（本轮）',
                    data.sync
                      ? data.sync.scopes.reduce(
                          (total, scope) =>
                            total + (scope.guardduty.count || 0),
                          0,
                        )
                      : '—',
                  ],
                  ['同步间隔', `${data.refresh_seconds / 60} 分钟`],
                ]}
              />
            )}
            {name === 'Security Hub' && (
              <>
                {hubRegions.length ? (
                  <Details
                    items={[
                      ['扫描区域', hubRegions.join(', ')],
                      ...hubScopes.map((scope): [string, string | number] => [
                        `${scope.region} · 本轮读取`,
                        scope.count ?? '—',
                      ]),
                    ]}
                  />
                ) : (
                  <p className="integration-message">
                    设置 MONITOR_SECURITY_HUB_REGIONS 后定期同步发现。
                  </p>
                )}
                {hubScopes.flatMap(({ region, warnings }) =>
                  warnings.map((warning) => (
                    <Notice key={`${region}:${warning}`} warning>
                      {region} · {warning}
                    </Notice>
                  )),
                )}
                <a
                  className="button button-secondary small-button queue-events-link"
                  href="#events?source=securityhub"
                >
                  查看发现 <ArrowRight size={15} />
                </a>
              </>
            )}
            {name === 'Athena' &&
              (data.athena ? (
                <Details
                  items={[
                    ['表', `${data.athena.database}.${data.athena.table}`],
                    ['工作组', data.athena.workgroup],
                    ['区域', data.athena.region],
                    ['日期分区列', data.athena.date_partition],
                  ]}
                />
              ) : (
                <p className="integration-message">
                  需要设置 Athena 区域、数据库、Trail 日志表和工作组。
                </p>
              ))}
          </section>
        ))}
      </div>
      <section className="card">
        <div className="card-heading">
          <div>
            <h2>CloudTrail Trails</h2>
            <p>最新采集状态与 S3 日志交付时间 · UTC</p>
          </div>
          <button
            className="button button-secondary small-button"
            disabled={data.sync_job.running}
            onClick={sync}
          >
            <RefreshCw
              size={15}
              className={data.sync_job.running ? 'spin' : ''}
            />
            同步
          </button>
        </div>
        {data.sync?.trails.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Trail</th>
                  <th>主区域</th>
                  <th>S3 日志桶</th>
                  <th>记录状态</th>
                  <th>上次交付</th>
                </tr>
              </thead>
              <tbody>
                {data.sync.trails.map((trail) => (
                  <tr key={`${trail.region}:${trail.name}`}>
                    <td>
                      <strong>{trail.name}</strong>
                      <small>{trail.multi_region ? '多区域' : '单区域'}</small>
                    </td>
                    <td>{trail.region}</td>
                    <td className="mono">{trail.bucket}</td>
                    <td>
                      <Pill
                        kind={
                          trail.logging === true && !trail.error
                            ? 'CONNECTED'
                            : 'REVIEW'
                        }
                      >
                        {trail.error
                          ? '交付异常'
                          : trail.logging === true
                            ? '记录中'
                            : trail.logging === false
                              ? '已停止'
                              : '未知'}
                      </Pill>
                      {trail.error && <small>{trail.error}</small>}
                    </td>
                    <td className="mono">{dateTime(trail.delivered_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty
            title="暂无 Trail 状态"
            description="同步后会显示当前凭证可见的 Trail。"
          />
        )}
      </section>
      {data.sync?.scopes.some(
        (scope) =>
          !scope.cloudtrail.complete ||
          !scope.guardduty.complete ||
          scope.trail_warnings.length > 0,
      ) && (
        <section className="card warning-card">
          <div className="card-heading">
            <div>
              <h2>需检查的区域</h2>
              <p>采集异常或覆盖不完整</p>
            </div>
            <ArrowDownRight className="muted-icon" size={19} />
          </div>
          {data.sync.scopes.flatMap((scope) =>
            [
              ...scope.cloudtrail.warnings,
              ...scope.guardduty.warnings,
              ...scope.trail_warnings,
            ].map((warning, index) => (
              <Notice key={`${scope.region}:${index}`} warning>
                <strong>{scope.region}</strong> · {warning}
              </Notice>
            )),
          )}
        </section>
      )}
    </>
  )
}
