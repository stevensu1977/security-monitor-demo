import {
  Activity,
  ArrowRight,
  ChevronRight,
  ClipboardCheck,
  Database,
  FileClock,
  KeyRound,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  RefreshCw,
  Settings2,
  ShieldCheck,
  X,
} from 'lucide-react'
import { StrictMode, useEffect, useState, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import { ApiError, api, setToken, useResource } from './api'
import { AuditPage } from './audit'
import { BaselinePage } from './baselines'
import { Empty, EventDrawer, Notice, Pill, dateTime } from './components'
import { CredentialReportPage } from './credential-report'
import {
  Dashboard,
  EventsPage,
  IntegrationsPage,
  sourceSummary,
} from './monitor'
import type { IntegrationsData, SecurityEvent } from './types'
import './styles.css'

const pages = [
  { id: 'overview', label: '安全概览', icon: LayoutDashboard },
  { id: 'events', label: '安全事件', icon: Activity },
  { id: 'audit', label: '审计查询', icon: FileClock },
  { id: 'credential-report', label: 'IAM 凭证报告', icon: KeyRound },
  { id: 'baselines', label: '安全基线', icon: ClipboardCheck },
  { id: 'integrations', label: '集成设置', icon: Settings2 },
] as const

function Brand() {
  return (
    <div className="brand">
      <span className="brand-mark">
        <ShieldCheck size={22} strokeWidth={2.4} />
      </span>
      <div>
        <strong>Cloud Security</strong>
        <small>AWS 安全监控</small>
      </div>
    </div>
  )
}

function Login({ login }: { login: () => void }) {
  const [value, setValue] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  async function enter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')
    setPending(true)
    setToken(value.trim())
    try {
      await api('/integrations')
      login()
    } catch (cause) {
      setToken('')
      setError((cause as Error).message)
    } finally {
      setPending(false)
    }
  }
  return (
    <main className="login-background">
      <section className="card login-card">
        <Brand />
        <div className="login-icon">
          <LockKeyhole size={24} />
        </div>
        <h1>访问安全控制台</h1>
        <p>输入服务端配置的访问令牌。</p>
        {error && <Notice>{error}</Notice>}
        <form onSubmit={enter}>
          <label>
            访问令牌
            <input
              type="password"
              required
              value={value}
              onChange={(event) => setValue(event.target.value)}
              autoComplete="off"
            />
          </label>
          <button className="button button-primary" disabled={pending}>
            {pending ? '验证中' : '进入控制台'}
            <ArrowRight size={17} />
          </button>
        </form>
      </section>
    </main>
  )
}

function App() {
  const [fragment, setFragment] = useState(() => location.hash.slice(1))
  const [route, query] = fragment.split('?', 2)
  const active = pages.find((item) => item.id === route) ?? pages[0]
  const page = active.id
  const [menu, setMenu] = useState(false)
  const [revision, setRevision] = useState(0)
  const [days, setDays] = useState(7)
  const [selected, setSelected] = useState<SecurityEvent>()
  const [eventError, setEventError] = useState('')
  const [saving, setSaving] = useState(false)
  const [syncError, setSyncError] = useState('')
  const [starting, setStarting] = useState(false)
  const { data, error, loading } = useResource<IntegrationsData>(
    '/integrations',
    revision,
    6000,
  )
  const refresh = () => setRevision((value) => value + 1)
  useEffect(() => {
    const navigate = () => {
      setFragment(location.hash.slice(1))
      setMenu(false)
      setSelected(undefined)
      window.scrollTo({ top: 0 })
    }
    window.addEventListener('hashchange', navigate)
    return () => window.removeEventListener('hashchange', navigate)
  }, [])
  async function sync() {
    setStarting(true)
    setSyncError('')
    try {
      await api('/sync', { method: 'POST' })
      refresh()
    } catch (cause) {
      setSyncError((cause as Error).message)
    } finally {
      setStarting(false)
    }
  }
  function select(event: SecurityEvent) {
    setEventError('')
    setSelected(event)
  }
  if (error instanceof ApiError && error.status === 401)
    return <Login login={refresh} />
  const health = data ? sourceSummary(data) : []
  const healthNotice =
    data?.mode === 'aws' &&
    (Boolean(data.sync_job.error) ||
      health.some((source) => source.status === 'REVIEW'))
  const syncRunning = starting || data?.sync_job.running
  return (
    <div className="app-shell">
      <button
        className={`mobile-cover ${menu ? 'visible' : ''}`}
        onClick={() => setMenu(false)}
        aria-label="关闭导航"
        tabIndex={menu ? 0 : -1}
      />
      <aside className={`sidebar ${menu ? 'sidebar-open' : ''}`}>
        <a className="brand-link" href="#overview" onClick={() => setMenu(false)}>
          <Brand />
        </a>
        <button
          className="icon-button sidebar-close"
          aria-label="关闭导航"
          onClick={() => setMenu(false)}
        >
          <X size={20} />
        </button>
        <nav aria-label="主导航" className="sidebar-nav">
          <p>工作台</p>
          {pages.map(({ id, label, icon: Icon }) => (
            <a
              key={id}
              href={`#${id}`}
              onClick={() => setMenu(false)}
              aria-current={page === id ? 'page' : undefined}
              className={`nav-item ${page === id ? 'active' : ''}`}
            >
              <Icon size={18} strokeWidth={1.9} />
              {label}
              {page === id && <ChevronRight size={15} className="nav-arrow" />}
            </a>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="workspace">
            <span className="workspace-icon">
              <Database size={17} />
            </span>
            <div>
              <strong>
                {data?.mode === 'aws' ? 'AWS 监控环境' : '本地工作区'}
              </strong>
              <small>
                {data?.mode === 'aws'
                  ? `${data.regions.length} 个监控区域`
                  : '演示数据'}
              </small>
            </div>
            <span
              className={`workspace-dot ${data?.mode === 'aws' ? 'live' : ''}`}
            />
          </div>
        </div>
      </aside>
      <div className="app-main">
        <header className="topbar">
          <div className="breadcrumbs">
            <button
              className="icon-button mobile-menu"
              aria-label="打开导航"
              onClick={() => setMenu(true)}
            >
              <Menu size={21} />
            </button>
            <span className="crumb-root">控制台</span>
            <ChevronRight size={14} />
            <strong>{active.label}</strong>
          </div>
          <div className="header-actions">
            {data?.mode === 'demo' && <Pill kind="DEMO">演示模式</Pill>}
            {healthNotice && (
              <a href="#integrations">
                <Pill kind="REVIEW">数据源需检查</Pill>
              </a>
            )}
            <button
              className="button button-secondary"
              onClick={() => void sync()}
              disabled={!data || syncRunning}
            >
              <RefreshCw size={16} className={syncRunning ? 'spin' : ''} />
              <span>{syncRunning ? '正在同步' : '同步数据'}</span>
            </button>
          </div>
        </header>
        <main className="main-content" id="main-content">
          {(syncError || error) && (
            <Notice>{syncError || error?.message}</Notice>
          )}
          {data ? (
            <>
              {page === 'overview' && (
                <Dashboard
                  integrations={data}
                  select={select}
                  revision={revision}
                  days={days}
                  setDays={setDays}
                />
              )}
              {page === 'events' && (
                <EventsPage
                  key={fragment}
                  select={select}
                  revision={revision}
                  initialChannel={
                    new URLSearchParams(query).get('channel') || ''
                  }
                  initialSource={
                    new URLSearchParams(query).get('source') || ''
                  }
                />
              )}
              {page === 'audit' && <AuditPage integrations={data} />}
              {page === 'credential-report' && <CredentialReportPage />}
              {page === 'baselines' && <BaselinePage updated={refresh} />}
              {page === 'integrations' && (
                <IntegrationsPage data={data} sync={() => void sync()} />
              )}
              <footer className="main-footer">
                <span>
                  {data.sync?.finished_at
                    ? `最近同步 ${dateTime(data.sync.finished_at)} UTC`
                    : '等待首次数据同步'}
                </span>
              </footer>
            </>
          ) : (
            <section className="card">
              <Empty
                title="无法连接监控服务"
                description="确认 Rust 服务已启动后刷新页面。"
                loading={loading && !error}
              />
            </section>
          )}
        </main>
      </div>
      {selected && (
        <EventDrawer
          event={selected}
          close={() => setSelected(undefined)}
          changed={(event) => {
            setSelected((current) =>
              current?.id === event.id ? event : current,
            )
            refresh()
          }}
          error={eventError}
          setError={setEventError}
          saving={saving}
          setSaving={setSaving}
        />
      )}
    </div>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
