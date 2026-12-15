import { useEffect, useState } from 'react'

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}

const tokenKey = 'aws-security-monitor-token'

export function setToken(token: string) {
  if (token) sessionStorage.setItem(tokenKey, token)
  else sessionStorage.removeItem(tokenKey)
}

async function fetchApi(path: string, options: RequestInit = {}) {
  const token = sessionStorage.getItem(tokenKey)
  const headers = new Headers(options.headers)
  if (token) headers.set('Authorization', `Bearer ${token}`)
  if (options.body) headers.set('Content-Type', 'application/json')
  const response = await fetch(`/api${path}`, { ...options, headers })
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    throw new ApiError(
      response.status,
      body?.error || `请求失败（HTTP ${response.status}）`,
    )
  }
  return response
}

export async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetchApi(path, options)
  return response.json()
}

export function download(name: string, content: Blob) {
  const url = URL.createObjectURL(content)
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export async function downloadReport() {
  const response = await fetchApi('/baseline/report')
  download('baseline-report.json', await response.blob())
}

export function useResource<T>(
  path: string | null,
  revision = 0,
  interval = 0,
) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState<ApiError | Error>()
  const [loading, setLoading] = useState(Boolean(path))
  useEffect(() => {
    if (!path) {
      setData(undefined)
      setError(undefined)
      setLoading(false)
      return
    }
    let active = true
    let pending = false
    const controller = new AbortController()
    const load = async () => {
      if (pending) return
      pending = true
      try {
        const value = await api<T>(path, { signal: controller.signal })
        if (active) {
          setData(value)
          setError(undefined)
        }
      } catch (cause) {
        if (active)
          setError(cause instanceof Error ? cause : new Error(String(cause)))
      } finally {
        pending = false
        if (active) setLoading(false)
      }
    }
    setLoading(true)
    void load()
    const timer = interval ? window.setInterval(load, interval) : undefined
    return () => {
      active = false
      controller.abort()
      window.clearInterval(timer)
    }
  }, [path, revision, interval])
  return { data, error, loading }
}
