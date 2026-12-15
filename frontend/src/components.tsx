import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  CircleCheck,
  Clock3,
  FileClock,
  Inbox,
  LoaderCircle,
  Radar,
  Shield,
  X,
} from 'lucide-react'
import { useEffect, useRef, type ReactNode } from 'react'
import { api } from './api'
import type { SecurityEvent, Source, Trend } from './types'

export const sourceNames: Record<Source, string> = {
  cloudtrail: 'CloudTrail',
  guardduty: 'GuardDuty',
  securityhub: 'Security Hub',
}
const sourceIcons = { cloudtrail: FileClock, guardduty: Radar, securityhub: Shield }
export const severityNames: Record<string, string> = {
  CRITICAL: '严重',
  HIGH: '高危',
  MEDIUM: '中危',
  LOW: '低危',
  INFO: '信息',
}
export const statusNames: Record<string, string> = {
  OPEN: '待处理',
  ACKNOWLEDGED: '处理中',
  RESOLVED: '已处置',
  RECORDED: '已记录',
  PASS: '通过',
  FAIL: '未通过',
  REVIEW: '需复核',
  UNKNOWN: '未知',
  NA: '不适用',
  SKIP: '已跳过',
  EXEMPT: '已豁免',
  PENDING: '未扫描',
}

export function dateTime(value: string | null | undefined) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.valueOf())) return value
  return date.toISOString().slice(0, 16).replace('T', ' ')
}

export function relative(value: string) {
  const diff = Math.max(
    0,
    Math.floor((Date.now() - new Date(value).valueOf()) / 1000),
  )
  if (diff < 60) return '刚刚'
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`
  return `${Math.floor(diff / 86400)} 天前`
}

export function Pill({
  kind,
  children,
  dot = true,
}: {
  kind: string
  children?: ReactNode
  dot?: boolean
}) {
  return (
    <span className={`pill pill-${kind.toLowerCase()}`}>
      {dot && <i />}
      {children ?? statusNames[kind] ?? severityNames[kind] ?? kind}
    </span>
  )
}

export function Notice({
  children,
  warning = false,
}: {
  children: ReactNode
  warning?: boolean
}) {
  return (
    <div
      role={warning ? 'status' : 'alert'}
      className={`notice ${warning ? 'notice-warn' : ''}`}
    >
      <AlertCircle size={17} />
      <div>{children}</div>
    </div>
  )
}

export function Empty({
  title = '暂无记录',
  description,
  loading = false,
}: {
  title?: string
  description?: string
  loading?: boolean
}) {
  const Icon = loading ? LoaderCircle : Inbox
  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon size={23} className={loading ? 'spin' : ''} />
      </span>
      <strong>{loading ? '正在加载' : title}</strong>
      {description && <p>{description}</p>}
    </div>
  )
}

export function SourceChip({ source }: { source: Source }) {
  const Icon = sourceIcons[source]
  return (
    <span className={`source-chip ${source}`}>
      <Icon size={14} />
      {sourceNames[source]}
    </span>
  )
}

export function EventsTable({
  events,
  select,
  loading = false,
}: {
  events: SecurityEvent[]
  select: (event: SecurityEvent) => void
  loading?: boolean
}) {
  if (!events.length)
    return (
      <Empty
        title="没有符合条件的事件"
        description={!loading ? '可以调整筛选，或等待采集完成。' : undefined}
        loading={loading}
      />
    )
  return (
    <div className="table-wrap">
      <table className="data-table event-table">
        <thead>
          <tr>
            <th>事件</th>
            <th>来源 / 采集渠道</th>
            <th>严重性</th>
            <th>状态</th>
            <th>发生 / 更新</th>
            <th>
              <span className="sr-only">详情</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id}>
              <td>
                <button className="table-title" onClick={() => select(event)}>
                  {event.title}
                </button>
                <small>
                  {typeof event.evidence.policy_name === 'string'
                    ? event.evidence.policy_name
                    : event.service || event.region}{' '}
                  <span>·</span> {event.region}
                </small>
              </td>
              <td>
                <SourceChip source={event.source} />
                <small>{event.channel}</small>
              </td>
              <td>
                <Pill kind={event.severity} />
              </td>
              <td>
                <Pill kind={event.status} />
              </td>
              <td>
                <span
                  className="time-label"
                  title={`${dateTime(event.updated_at)} UTC`}
                >
                  {relative(event.updated_at)}
                </span>
              </td>
              <td>
                <button
                  className="icon-button row-arrow"
                  aria-label={`查看 ${event.title}`}
                  onClick={() => select(event)}
                >
                  <ChevronRight size={16} />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Pagination({
  page,
  setPage,
  total,
  size,
}: {
  page: number
  setPage: (page: number) => void
  total: number
  size: number
}) {
  const pages = Math.max(1, Math.ceil(total / size))
  return (
    <div className="pagination">
      <span>
        共 {total.toLocaleString()} 条 · 第 {Math.min(page + 1, pages)} /{' '}
        {pages} 页
      </span>
      <div>
        <button
          className="icon-button"
          aria-label="上一页"
          disabled={page === 0}
          onClick={() => setPage(page - 1)}
        >
          <ChevronLeft size={17} />
        </button>
        <button
          className="icon-button"
          aria-label="下一页"
          disabled={page + 1 >= pages}
          onClick={() => setPage(page + 1)}
        >
          <ChevronRight size={17} />
        </button>
      </div>
    </div>
  )
}

export function Drawer({
  title,
  subtitle,
  close,
  children,
}: {
  title: string
  subtitle?: string
  close: () => void
  children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    ref.current?.showModal()
  }, [])
  return (
    <dialog
      ref={ref}
      className="drawer"
      onCancel={close}
      onClick={(event) => {
        if (event.target === event.currentTarget) close()
      }}
    >
      <div className="drawer-body">
        <div className="drawer-head">
          <div>
            <h2>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <button className="icon-button" onClick={close} aria-label="关闭详情">
            <X size={19} />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  )
}

export function Details({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="details">
      {items.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value || '—'}</dd>
        </div>
      ))}
    </dl>
  )
}

export function EventDrawer({
  event,
  close,
  changed,
  error,
  setError,
  saving,
  setSaving,
}: {
  event: SecurityEvent
  close: () => void
  changed: (event: SecurityEvent) => void
  error: string
  setError: (error: string) => void
  saving: boolean
  setSaving: (saving: boolean) => void
}) {
  async function change(status: SecurityEvent['status']) {
    setSaving(true)
    setError('')
    try {
      await api(`/events/${event.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      })
      changed({ ...event, status })
    } catch (cause) {
      setError((cause as Error).message)
    } finally {
      setSaving(false)
    }
  }
  const code = Object.fromEntries(
    Object.entries(event.evidence).filter(
      ([, value]) => value !== null && value !== '',
    ),
  )
  return (
    <Drawer title={event.title} subtitle={event.service} close={close}>
      <div className="detail-pills">
        <SourceChip source={event.source} />
        <Pill kind={event.severity} />
        <Pill kind={event.status} />
      </div>
      {event.summary && event.summary !== event.service && (
        <p className="description">{event.summary}</p>
      )}
      <Details
        items={[
          ['账户', event.account],
          ['区域', event.region],
          ['首次发现 / 操作时间 (UTC)', dateTime(event.time)],
          ['最近更新 (UTC)', dateTime(event.updated_at)],
          ['用户 / 资源', event.actor],
          ['源 IP', event.ip],
          ['采集渠道', event.channel],
          ['错误代码', event.error_code],
          ['事件 ID', event.source_id],
        ]}
      />
      {Object.keys(code).length > 0 && (
        <>
          <h3>事件摘要</h3>
          <pre className="code-block">{JSON.stringify(code, null, 2)}</pre>
        </>
      )}
      {error && <Notice>{error}</Notice>}
      {event.status !== 'RECORDED' && (
        <div className="drawer-actions">
          <p>处置状态记录在此控制台。</p>
          <div>
            {event.status !== 'OPEN' && (
              <button
                className="button button-secondary"
                disabled={saving}
                onClick={() => void change('OPEN')}
              >
                重新打开
              </button>
            )}
            {event.status === 'OPEN' && (
              <button
                className="button button-secondary"
                disabled={saving}
                onClick={() => void change('ACKNOWLEDGED')}
              >
                <Clock3 size={16} />
                标为处理中
              </button>
            )}
            {event.status !== 'RESOLVED' && (
              <button
                className="button button-primary"
                disabled={saving}
                onClick={() => void change('RESOLVED')}
              >
                <CircleCheck size={16} />
                标为已处置
              </button>
            )}
          </div>
        </div>
      )}
    </Drawer>
  )
}

const series = [
  { key: 'cloudtrail', color: '#4e6cf3', tint: 'rgba(78, 108, 243, .16)' },
  { key: 'guardduty', color: '#f29748', tint: 'rgba(242, 151, 72, .15)' },
  { key: 'securityhub', color: '#8055cc', tint: 'rgba(128, 85, 204, .14)' },
] as const

export function TrendChart({ points }: { points: Trend[] }) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const highlight = useRef<number | null>(null)
  useEffect(() => {
    const element = canvas.current
    if (!element || !points.length) return
    const draw = () => {
      const { width, height } = element.getBoundingClientRect()
      const ratio = window.devicePixelRatio || 1
      element.width = Math.round(width * ratio)
      element.height = Math.round(height * ratio)
      const ctx = element.getContext('2d')
      if (!ctx) return
      ctx.scale(ratio, ratio)
      const left = 34,
        top = 15,
        right = 17,
        bottom = 28
      const plotWidth = Math.max(1, width - left - right),
        plotHeight = height - top - bottom
      const max = Math.max(
        4,
        ...points.flatMap((point) => series.map(({ key }) => point[key])),
      )
      const step = Math.ceil(max / 4 / (max > 25 ? 5 : 1)) * (max > 25 ? 5 : 1)
      const x = (i: number) =>
        left + (plotWidth * i) / Math.max(1, points.length - 1)
      const y = (count: number) => top + plotHeight * (1 - count / (step * 4))
      ctx.font = '11px Inter, system-ui, sans-serif'
      ctx.fillStyle = '#7b879b'
      ctx.textAlign = 'right'
      ctx.textBaseline = 'middle'
      for (let i = 0; i <= 4; i++) {
        const lineY = y(i * step)
        ctx.strokeStyle = '#e9edf4'
        ctx.lineWidth = 1
        ctx.setLineDash(i ? [4, 4] : [])
        ctx.beginPath()
        ctx.moveTo(left, lineY)
        ctx.lineTo(width - right, lineY)
        ctx.stroke()
        ctx.fillText(String(i * step), left - 9, lineY)
      }
      ctx.setLineDash([])
      ctx.textAlign = 'center'
      points.forEach((point, i) => {
        const stride = Math.ceil(points.length / (width < 390 ? 4 : 7))
        if (
          i === 0 ||
          i === points.length - 1 ||
          (i + stride / 2 < points.length - 1 && i % stride === 0)
        ) {
          const label = point.date.includes('T')
            ? point.date.slice(11, 16)
            : point.date.slice(5).replace('-', '/')
          ctx.fillText(label, x(i), height - 9)
        }
      })
      for (const item of series) {
        const trace = () => {
          ctx.moveTo(x(0), y(points[0][item.key]))
          for (let i = 1; i < points.length; i++) {
            const middle = (x(i - 1) + x(i)) / 2
            ctx.bezierCurveTo(
              middle,
              y(points[i - 1][item.key]),
              middle,
              y(points[i][item.key]),
              x(i),
              y(points[i][item.key]),
            )
          }
        }
        const gradient = ctx.createLinearGradient(0, top, 0, top + plotHeight)
        gradient.addColorStop(0, item.tint)
        gradient.addColorStop(1, 'rgba(255,255,255,0)')
        ctx.beginPath()
        trace()
        ctx.lineTo(x(points.length - 1), y(0))
        ctx.lineTo(x(0), y(0))
        ctx.closePath()
        ctx.fillStyle = gradient
        ctx.fill()
        ctx.beginPath()
        trace()
        ctx.lineWidth = 2.5
        ctx.strokeStyle = item.color
        ctx.stroke()
        if (points.length <= 10 || highlight.current !== null) {
          const indexes =
            points.length <= 10 ? points.map((_, i) => i) : [highlight.current!]
          for (const i of indexes) {
            ctx.beginPath()
            ctx.arc(
              x(i),
              y(points[i][item.key]),
              i === highlight.current ? 4.5 : 3,
              0,
              Math.PI * 2,
            )
            ctx.strokeStyle = item.color
            ctx.fillStyle = '#fff'
            ctx.lineWidth = 2
            ctx.fill()
            ctx.stroke()
          }
        }
      }
      const i = highlight.current
      if (i !== null) {
        const point = points[i]
        const box = Math.min(
          width - 156,
          Math.max(left, x(i) + (x(i) > width - 165 ? -156 : 12)),
        )
        ctx.fillStyle = '#152034'
        ctx.beginPath()
        ctx.roundRect(box, top + 5, 144, 82, 7)
        ctx.fill()
        ctx.fillStyle = '#fff'
        ctx.textAlign = 'left'
        ctx.fillText(
          point.date.replace('T', ' ').replace('Z', ''),
          box + 10,
          top + 21,
        )
        ctx.fillStyle = '#d7dff0'
        series.forEach(({ key }, index) =>
          ctx.fillText(`${sourceNames[key]} ${point[key]}`, box + 10, top + 39 + index * 16),
        )
      }
    }
    const move = (event: PointerEvent) => {
      highlight.current = Math.max(
        0,
        Math.min(
          points.length - 1,
          Math.round(
            ((event.offsetX - 34) / (element.clientWidth - 51)) *
              (points.length - 1),
          ),
        ),
      )
      draw()
    }
    const leave = () => {
      highlight.current = null
      draw()
    }
    const observer = new ResizeObserver(draw)
    observer.observe(element)
    element.addEventListener('pointermove', move)
    element.addEventListener('pointerleave', leave)
    return () => {
      observer.disconnect()
      element.removeEventListener('pointermove', move)
      element.removeEventListener('pointerleave', leave)
      highlight.current = null
    }
  }, [points])
  return (
    <canvas
      ref={canvas}
      className="trend-canvas"
      role="img"
      aria-label="CloudTrail、GuardDuty 和 Security Hub 按 UTC 时段统计的事件趋势"
    />
  )
}

export function ChartLegend() {
  return (
    <div className="chart-legend">
      {series.map(({ key, color }) => (
        <span key={key}>
          <i style={{ backgroundColor: color }} />
          {sourceNames[key]}
        </span>
      ))}
    </div>
  )
}

export function LoaderButtonIcon() {
  return <LoaderCircle size={16} className="spin" />
}
