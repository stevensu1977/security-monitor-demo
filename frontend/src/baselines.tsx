import { ClipboardCheck, Download, Search, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { api, downloadReport, useResource } from './api'
import {
  Details,
  Drawer,
  Empty,
  LoaderButtonIcon,
  Notice,
  Pagination,
  Pill,
  dateTime,
  statusNames,
} from './components'
import { PageHeading } from './monitor'
import type { BaselineData, CheckResult, Control, Manual } from './types'

function isControl(row: Control | Manual): row is Control {
  return 'severity' in row
}

function ControlDrawer({
  control,
  close,
  revision,
}: {
  control: Control
  close: () => void
  revision: number
}) {
  const [page, setPage] = useState(0)
  const size = 10
  const { data, error, loading } = useResource<{
    total: number
    items: CheckResult[]
  }>(
    `/baseline/results?control=${control.id}&limit=${size}&offset=${size * page}`,
    revision,
  )
  return (
    <Drawer
      title={control.title}
      subtitle={`${control.id} · AWS Well-Architected ${control.wa}`}
      close={close}
    >
      <div className="detail-pills">
        <Pill kind={control.status} />
        <Pill kind={control.severity} />
      </div>
      <h3>判定条件</h3>
      <p className="description">{control.requirement}</p>
      <h3>整改建议</h3>
      <p className="description">{control.remediation}</p>
      <h3>资源检查结果</h3>
      {error && <Notice>{error.message}</Notice>}
      {data?.items.length ? (
        <>
          <div className="evidence-list">
            {data.items.map((item, i) => (
              <details
                key={`${item.account}:${item.region}:${item.resource}:${i}`}
              >
                <summary>
                  <span>
                    <strong title={item.resource}>{item.resource}</strong>
                    <small>
                      {item.account} · {item.region}
                    </small>
                  </span>
                  <Pill kind={item.status} />
                </summary>
                <div>
                  <p>检查时间 {dateTime(item.checked_at)} UTC</p>
                  <pre className="code-block">
                    {JSON.stringify(item.evidence, null, 2)}
                  </pre>
                  {item.exception && (
                    <>
                      <p>原始状态 {item.original_status}</p>
                      <pre className="code-block">
                        {JSON.stringify(item.exception, null, 2)}
                      </pre>
                    </>
                  )}
                </div>
              </details>
            ))}
          </div>
          <Pagination
            page={page}
            setPage={setPage}
            total={data.total}
            size={size}
          />
        </>
      ) : (
        <Empty title="暂无资源检查记录" loading={loading} />
      )}
    </Drawer>
  )
}

export function BaselinePage({ updated }: { updated: () => void }) {
  const [revision, setRevision] = useState(0)
  const [tab, setTab] = useState<'auto' | 'manual'>('auto')
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(0)
  const [selected, setSelected] = useState<Control | Manual>()
  const [actionError, setActionError] = useState('')
  const [starting, setStarting] = useState(false)
  const { data, error, loading } = useResource<BaselineData>(
    '/baseline',
    revision,
    3500,
  )
  const size = 12
  const term = search.trim().toLowerCase()
  const matches = (row: Control | Manual) =>
    `${row.id} ${row.title} ${row.wa}`.toLowerCase().includes(term)
  const rows =
    tab === 'auto'
      ? data?.controls.filter(
          (row) => matches(row) && (!status || row.status === status),
        )
      : data?.manual.filter(matches)
  async function run() {
    setStarting(true)
    setActionError('')
    try {
      await api('/baseline/scan', { method: 'POST' })
      setRevision((value) => value + 1)
      updated()
    } catch (cause) {
      setActionError((cause as Error).message)
    } finally {
      setStarting(false)
    }
  }
  async function exportReport() {
    setActionError('')
    try {
      await downloadReport()
    } catch (cause) {
      setActionError((cause as Error).message)
    }
  }
  const counts = data?.counts || {}
  const accountScope = data?.scope?.accounts
    ?.map(
      (account) =>
        `${account.account || '未知账户'}${account.incomplete ? '（扫描未完成）' : account.scanned_regions?.length ? ` · ${account.scanned_regions.join(', ')}` : ''}`,
    )
    .join('；')
  return (
    <>
      <PageHeading
        title="安全基线"
        description="AWS 安全检查工具包中的自动配置检查及人工验收要求。"
        actions={
          <>
            <button
              className="button button-secondary"
              disabled={!data?.generated_at}
              onClick={() => void exportReport()}
            >
              <Download size={17} />
              导出报告
            </button>
            <button
              className="button button-primary"
              disabled={starting || data?.job.running}
              onClick={() => void run()}
            >
              {starting || data?.job.running ? (
                <LoaderButtonIcon />
              ) : (
                <ShieldCheck size={17} />
              )}
              {starting || data?.job.running ? '扫描中' : '运行扫描'}
            </button>
          </>
        }
      />
      {(actionError || error || data?.job.error) && (
        <Notice>{actionError || error?.message || data?.job.error}</Notice>
      )}
      {data?.scope?.accounts?.some((account) => account.incomplete) && (
        <Notice warning>
          部分账户扫描未完成。可下载报告查看 SYS-01 执行覆盖记录。
        </Notice>
      )}
      <div className="baseline-overview card">
        <div>
          <span className="icon-tile tile-teal">
            <ShieldCheck size={21} />
          </span>
          <div>
            <strong>最近一次扫描</strong>
            <small>
              {data?.generated_at
                ? `${dateTime(data.generated_at)} UTC`
                : '等待首次扫描'}
            </small>
            {accountScope && <small title={accountScope}>{accountScope}</small>}
          </div>
        </div>
        <div className="baseline-counts">
          {['PASS', 'FAIL', 'REVIEW', 'UNKNOWN'].map((kind) => (
            <div key={kind}>
              <span>{statusNames[kind]}</span>
              <strong>{counts[kind as keyof typeof counts] || 0}</strong>
            </div>
          ))}
        </div>
      </div>
      <section className="card">
        <div className="card-heading baseline-heading">
          <div className="mode-tabs" role="group" aria-label="检查类型">
            <button
              className={tab === 'auto' ? 'active' : ''}
              aria-pressed={tab === 'auto'}
              onClick={() => {
                setTab('auto')
                setPage(0)
              }}
            >
              <ShieldCheck size={16} />
              自动检查 <span>{data?.controls.length ?? 45}</span>
            </button>
            <button
              className={tab === 'manual' ? 'active' : ''}
              aria-pressed={tab === 'manual'}
              onClick={() => {
                setTab('manual')
                setPage(0)
              }}
            >
              <ClipboardCheck size={16} />
              人工验收 <span>{data?.manual.length ?? 14}</span>
            </button>
          </div>
        </div>
        <div className="filter-bar">
          <label className="search-field">
            <Search size={17} />
            <input
              aria-label="搜索基线检查"
              placeholder="搜索控制编号、名称或映射"
              value={search}
              onChange={(event) => {
                setSearch(event.target.value)
                setPage(0)
              }}
            />
          </label>
          {tab === 'auto' && (
            <select
              aria-label="基线状态"
              value={status}
              onChange={(event) => {
                setStatus(event.target.value)
                setPage(0)
              }}
            >
              <option value="">全部状态</option>
              {[
                'PASS',
                'FAIL',
                'REVIEW',
                'UNKNOWN',
                'NA',
                'SKIP',
                'EXEMPT',
                'PENDING',
              ].map((key) => (
                <option key={key} value={key}>
                  {statusNames[key]}
                </option>
              ))}
            </select>
          )}
        </div>
        {rows?.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>控制编号</th>
                  <th>检查项</th>
                  <th>WA 映射</th>
                  {tab === 'auto' && (
                    <>
                      <th>严重性</th>
                      <th>状态</th>
                      <th>资源记录</th>
                    </>
                  )}
                </tr>
              </thead>
              <tbody>
                {rows.slice(page * size, (page + 1) * size).map((row) => (
                  <tr key={row.id}>
                    <td className="mono control-id">{row.id}</td>
                    <td>
                      <button
                        className="table-title"
                        onClick={() => setSelected(row)}
                      >
                        {row.title}
                      </button>
                    </td>
                    <td className="mono">{row.wa}</td>
                    {isControl(row) && (
                      <>
                        <td>
                          <Pill kind={row.severity} />
                        </td>
                        <td>
                          <Pill kind={row.status} />
                        </td>
                        <td>{row.records}</td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="没有匹配的检查项" loading={loading} />
        )}
        <Pagination
          page={page}
          setPage={setPage}
          total={rows?.length || 0}
          size={size}
        />
      </section>
      {selected &&
        (isControl(selected) ? (
          <ControlDrawer
            key={selected.id}
            control={
              data?.controls.find((control) => control.id === selected.id) ??
              selected
            }
            close={() => setSelected(undefined)}
            revision={revision}
          />
        ) : (
          <Drawer
            title={selected.title}
            subtitle={`${selected.id} · AWS Well-Architected ${selected.wa}`}
            close={() => setSelected(undefined)}
          >
            <h3>检查与验收要求</h3>
            <p className="description">{selected.requirement}</p>
            <Details items={[['检查方式', '人工验收']]} />
          </Drawer>
        ))}
    </>
  )
}
