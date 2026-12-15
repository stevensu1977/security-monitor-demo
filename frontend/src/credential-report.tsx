import { RefreshCw, Search } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api, useResource } from './api'
import {
  Details,
  Drawer,
  Empty,
  Notice,
  Pagination,
  Pill,
  dateTime,
} from './components'
import { PageHeading } from './monitor'
import type { AccessKey, CredentialReport } from './types'

const endpoint = '/iam/credential-report'
const pageSize = 15

const columnNames: Record<string, string> = {
  user_creation_time: '创建时间',
  password_enabled: '控制台密码',
  password_last_used: '密码最近使用',
  password_last_changed: '密码最近变更',
  password_next_rotation: '密码下次轮换',
  mfa_active: 'MFA',
}

const credentialFields: Record<string, string> = {
  active: '状态',
  last_rotated: '最近轮换',
  last_used_date: '最近使用',
  last_used_region: '最近使用区域',
  last_used_service: '最近使用服务',
}

function columnName(column: string) {
  const credential = /^(access_key|cert)_([12])_(.+)$/.exec(column)
  if (!credential) return columnNames[column] || column
  const [, kind, number, field] = credential
  const label = kind === 'access_key' ? '访问密钥' : '签名证书'
  const fieldLabel =
    kind === 'access_key' && field === 'last_rotated'
      ? '创建或最近更新'
      : credentialFields[field] || field
  return `${label} ${number} · ${fieldLabel}`
}

function credentialValue(value: string) {
  switch (value) {
    case 'N/A':
      return '不适用'
    case 'no_information':
      return '无记录'
    case 'not_supported':
      return '不支持'
    case 'true':
      return '已启用'
    case 'false':
      return '未启用'
    default:
      return dateTime(value)
  }
}

function CredentialStatus({
  value,
  mfa = false,
}: {
  value: string
  mfa?: boolean
}) {
  if (value === 'true')
    return <Pill kind={mfa ? 'PASS' : 'CONFIGURED'}>已启用</Pill>
  if (value === 'false') return <Pill kind={mfa ? 'REVIEW' : 'NA'}>未启用</Pill>
  return <span className="time-label">{credentialValue(value)}</span>
}

function AccessKeyReportCell({
  active,
  lastRotated,
}: {
  active: string
  lastRotated: string
}) {
  return (
    <td>
      <CredentialStatus value={active} />
      <small>{credentialValue(lastRotated)}</small>
    </td>
  )
}

const keyStatuses: Record<string, string> = {
  Active: '已启用',
  Inactive: '未启用',
  Expired: '已过期',
}

function AccessKeyCreationTimes({ user }: { user: string }) {
  const isRoot = user === '<root_account>'
  const path = isRoot
    ? null
    : `${endpoint}/access-keys?${new URLSearchParams({ user })}`
  const { data, error, loading } = useResource<AccessKey[]>(path)
  return (
    <>
      <h3>AK/SK 创建时间 (UTC)</h3>
      {isRoot ? (
        <p className="description">Root 的创建或最近更新时间见下方报告字段。</p>
      ) : loading ? (
        <p className="description" role="status">
          正在读取访问密钥。
        </p>
      ) : error ? (
        <Notice>无法读取创建时间。{error.message}</Notice>
      ) : data?.length ? (
        <dl className="details">
          {data.map((key, index) => (
            <div key={`${key.suffix}-${key.created_at}-${index}`}>
              <dt>
                密钥末四位 <span className="mono">{key.suffix}</span>
              </dt>
              <dd>
                <time dateTime={key.created_at}>
                  {key.created_at.replace('T', ' ').replace(/Z$/, '')}
                </time>
                {' · '}
                {keyStatuses[key.status] || key.status}
              </dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className="description">该用户没有访问密钥。</p>
      )}
    </>
  )
}

export function CredentialReportPage() {
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(0)
  const [selectedArn, setSelectedArn] = useState('')
  const [revision, setRevision] = useState(0)
  const [generating, setGenerating] = useState(false)
  const [polling, setPolling] = useState(false)
  const [generationError, setGenerationError] = useState('')
  const { data, error, loading } = useResource<CredentialReport>(
    endpoint,
    revision,
    polling ? 2000 : 0,
  )
  const report = data?.status === 'ready' ? data : undefined
  useEffect(() => {
    if (!polling) return
    const timer = window.setTimeout(() => setPolling(false), 20_000)
    return () => window.clearTimeout(timer)
  }, [polling])
  useEffect(() => {
    if (polling && report) setPolling(false)
  }, [polling, report])

  async function generate() {
    setGenerationError('')
    setGenerating(true)
    try {
      await api(endpoint, { method: 'POST' })
      setPolling(true)
    } catch (cause) {
      setGenerationError((cause as Error).message)
    } finally {
      setGenerating(false)
    }
  }

  const query = search.trim().toLowerCase()
  const users =
    report?.users.filter(({ user, arn }) =>
      `${user} ${arn}`.toLowerCase().includes(query),
    ) ?? []
  const currentPage = Math.min(
    page,
    Math.max(0, Math.ceil(users.length / pageSize) - 1),
  )
  const selected = report?.users.find((user) => user.arn === selectedArn)
  const canGenerate =
    data?.status === 'not_present' || data?.status === 'expired'
  const busy = loading || generating || polling
  const waiting = generating || polling || data?.status === 'in_progress'
  return (
    <>
      <PageHeading
        title="IAM 凭证报告"
        description="查看当前账户的 Root 和 IAM 用户的 MFA、密码和访问密钥状态。"
      />
      {(generationError || error) && (
        <Notice>{generationError || error?.message}</Notice>
      )}
      <section className="card">
        <div className="card-heading">
          <div>
            <h2>账户凭证</h2>
            {report && <p>报告生成于 {dateTime(report.generated_at)} UTC</p>}
          </div>
          <div className="credential-report-actions">
            {canGenerate && (
              <button
                className="button button-primary"
                disabled={busy}
                onClick={() => void generate()}
              >
                {waiting ? '正在生成' : '生成报告'}
              </button>
            )}
            <button
              className="button button-secondary"
              disabled={busy}
              onClick={() => {
                setGenerationError('')
                setRevision((value) => value + 1)
              }}
            >
              <RefreshCw size={15} className={busy ? 'spin' : ''} />
              刷新
            </button>
          </div>
        </div>
        {report ? (
          <>
            <div className="filter-bar">
              <label className="search-field">
                <Search size={17} />
                <input
                  aria-label="搜索 IAM 用户"
                  placeholder="搜索用户名或 ARN"
                  value={search}
                  onChange={(event) => {
                    setSearch(event.target.value)
                    setPage(0)
                  }}
                />
              </label>
            </div>
            {users.length ? (
              <div className="table-wrap">
                <table className="data-table credential-report-table">
                  <thead>
                    <tr>
                      <th>用户</th>
                      <th>MFA</th>
                      <th>控制台密码</th>
                      <th>密码最近使用 (UTC)</th>
                      <th>AK/SK 1 · 创建或更新 (UTC)</th>
                      <th>AK/SK 2 · 创建或更新 (UTC)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users
                      .slice(
                        currentPage * pageSize,
                        (currentPage + 1) * pageSize,
                      )
                      .map((user) => (
                        <tr key={user.arn}>
                          <td>
                            <button
                              className="table-title"
                              onClick={() => setSelectedArn(user.arn)}
                            >
                              {user.user === '<root_account>'
                                ? 'Root'
                                : user.user}
                            </button>
                            <small title={user.arn}>{user.arn}</small>
                          </td>
                          <td>
                            <CredentialStatus value={user.mfa_active} mfa />
                          </td>
                          <td>
                            <CredentialStatus value={user.password_enabled} />
                          </td>
                          <td className="time-label">
                            {credentialValue(user.password_last_used)}
                          </td>
                          <AccessKeyReportCell
                            active={user.access_key_1_active}
                            lastRotated={user.access_key_1_last_rotated}
                          />
                          <AccessKeyReportCell
                            active={user.access_key_2_active}
                            lastRotated={user.access_key_2_last_rotated}
                          />
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty
                title={query ? '没有符合条件的用户' : '报告没有用户记录'}
              />
            )}
            <Pagination
              page={currentPage}
              setPage={setPage}
              total={users.length}
              size={pageSize}
            />
          </>
        ) : (
          <Empty
            loading={loading && !data}
            title={
              waiting
                ? 'IAM 正在生成报告'
                : data?.status === 'expired'
                  ? '凭证报告已过期'
                  : error
                    ? '无法读取凭证报告'
                    : '暂无凭证报告'
            }
            description={
              waiting ? '报告就绪后即可查看，可点击刷新重新检查。' : undefined
            }
          />
        )}
      </section>
      {selected && report && (
        <Drawer
          title={selected.user === '<root_account>' ? 'Root' : selected.user}
          subtitle="凭证详情 · 时间为 UTC"
          close={() => setSelectedArn('')}
        >
          <AccessKeyCreationTimes key={selected.arn} user={selected.user} />
          <Details
            items={report.columns
              .filter((column) => column !== 'user')
              .map((column) => [
                column === 'arn' ? 'ARN' : columnName(column),
                credentialValue(selected[column]),
              ])}
          />
        </Drawer>
      )}
    </>
  )
}
