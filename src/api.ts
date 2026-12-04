export type Role = 'VIEWER' | 'SOC_ANALYST' | 'SOC_MANAGER' | 'SUPER_ADMIN'
export type User = {
  id: number; name: string; email: string; username: string; role: Role
  verified: boolean; blocked: boolean; must_change: boolean
}
export type Session = { user: User; csrf: string }
export type Page<T> = { total: number; items: T[] }
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type Source = {
  id: number; name: string; kind: string; enabled: boolean; collector: boolean
  last_seen: string | null; active: boolean; collector_token?: string
  reader_health: 'ok' | 'error' | 'paused' | 'unknown'
}
export type SecurityEvent = {
  id: number; source_id: number; source: string; event_id: string; timestamp: string; ingested: string
  hostname: string; source_ip: string; username: string; category: string; severity: Severity
  action: string; outcome: string; message: string; raw?: unknown; metadata?: unknown
  origin: 'manual' | 'collector' | 'legacy'
}
export type TimelineItem = { kind: string; actor: string; text: string; created: string }
export type WorkItem = {
  id: number; title: string; description: string; severity: Severity; status: string
  assigned_to: number | null; created: string; timeline?: TimelineItem[]
  hostname?: string; username?: string; evidence?: number[]; confidence?: number
  resolution?: string; alerts?: WorkItem[]; rule_id?: number
}
export const severityLevels = ['info', 'low', 'medium', 'high', 'critical'] as const
export const eventOrigins = { manual: 'Manual import', collector: 'Collector API', legacy: 'Unknown origin' }
export const readerStates = { ok: 'Reading available', error: 'Read error', paused: 'Spool full', unknown: 'Unknown' }
export const ranks: Record<Role, number> = { VIEWER: 0, SOC_ANALYST: 1, SOC_MANAGER: 2, SUPER_ADMIN: 3 }
export const authKey = ['session']
export const queryString = (params: Record<string, string | number | boolean | null | undefined>) => {
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== '' && value !== null && value !== undefined) query.set(key, String(value))
  }
  const text = query.toString()
  return text ? '?' + text : ''
}
export const time = (value?: string | null) => value
  ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value))
  : '—'
export const number = (value: number) => new Intl.NumberFormat().format(value)

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message) }
}

type Options = { method?: string; body?: unknown; csrf?: string; signal?: AbortSignal; raw?: boolean }
async function request(path: string, options: Options = {}) {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (options.csrf) headers['X-CSRF-Token'] = options.csrf
  if (options.body !== undefined) headers['Content-Type'] = options.raw ? 'application/octet-stream' : 'application/json'
  const response = await fetch('/api' + path, {
    method: options.method, credentials: 'same-origin', headers, signal: options.signal,
    body: options.body === undefined ? undefined : options.raw ? options.body as BodyInit : JSON.stringify(options.body),
  })
  if (!response.ok) {
    const problem = await response.json().catch(() => ({}))
    const message = typeof problem.detail === 'string' ? problem.detail : Array.isArray(problem.detail)
      ? problem.detail.map((error: { loc: string[]; msg: string }) => error.loc.slice(1).join('.') + ' — ' + error.msg).join(' · ')
      : 'Request failed. Please try again.'
    throw new ApiError(response.status, message)
  }
  return response
}
export async function api<T>(path: string, options?: Options): Promise<T> {
  return (await request(path, options)).json() as Promise<T>
}
export async function download(path: string, options?: Options) {
  const response = await request(path, options)
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = /filename="([^"]+)"/.exec(response.headers.get('content-disposition') ?? '')?.[1] ?? 'sentinelsiem-export'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
export const errorText = (error: unknown) => error instanceof Error ? error.message : 'Something went wrong.'

