import { useState, type FormEvent } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { Download, Plus, Upload } from 'lucide-react'
import { api, download, errorText, eventOrigins, queryString, readerStates, ranks, severityLevels, time, type Page, type SecurityEvent, type Session, type Source } from './api'
import { EventRows } from './event-rows'
import { Badge, Empty, Feedback, Field, formValues, Loading, Modal, PageTitle, Pager, Panel, Select, Table, useAction, useData } from './ui'

type Filters = Record<string, string>
type Saved = { id: number; name: string; filters: Filters }

export function Logs({ session, mode = 'logs' }: { session: Session; mode?: 'logs' | 'live' | 'history' }) {
  const [search, setSearch] = useSearchParams()
  const params = Object.fromEntries(search)
  const page = Number(params.page || 1)
  const action = useAction()
  const sources = useData<Source[]>('/sources')
  const saved = useData<Saved[]>('/saved-searches', mode === 'logs')
  const base = '/events' + queryString({ ...params, recent: mode === 'live' ? true : undefined })
  const data = useData<Page<SecurityEvent>>(base)
  const analyst = ranks[session.user.role] >= 1
  const [paused, setPaused] = useState(false)
  const [snapshot, setSnapshot] = useState<Page<SecurityEvent>>()
  const visible = paused ? snapshot : data.data
  function submit(event: FormEvent<HTMLFormElement>) {
    const next = formValues(event)
    setPaused(false)
    setSearch(queryString(next))
  }
  async function save(event: FormEvent<HTMLFormElement>, close: () => void) {
    const { name } = formValues(event)
    const { start, end } = params
    const filters = { q: params.q, hostname: params.hostname, username: params.username, severity: params.severity,
      category: params.category, source_id: params.source_id ? Number(params.source_id) : null,
      start, end, ascending: params.ascending === 'true' }
    const result = await action.run(() => api('/saved-searches', { method: 'PUT', csrf: session.csrf, body: { name, filters } }), 'Search saved.')
    if (result) close()
  }
  const title = mode === 'live' ? 'Live Events' : mode === 'history' ? 'Event History' : 'Log Explorer'
  return <><PageTitle title={title} detail={mode === 'live' ? 'Monitor the most recently ingested events.' : 'Search and investigate normalized telemetry.'}>
    {mode === 'live' && <button className="btn secondary" onClick={() => { setSnapshot(data.data); setPaused(!paused) }}>{paused ? 'Resume live view' : 'Pause live view'}</button>}
    {analyst && <button className="btn secondary" disabled={action.pending} onClick={() => action.run(() => download('/events/export.csv' + queryString(params)), 'Export downloaded.', false)}><Download size={16}/> Export CSV</button>}
    {mode === 'logs' && <Modal title="Save search" description="Save the current filters to your account." trigger={<button className="btn secondary">Save search</button>}>{close => <form className="form-stack" onSubmit={event => save(event, close)}><Feedback error={action.error}/><Field label="Search name"><input name="name" maxLength={80} required/></Field><button className="btn primary" disabled={action.pending}>Save</button></form>}</Modal>}
    </PageTitle><Feedback error={action.error} notice={action.notice}/>
    {mode !== 'live' && <Panel title="Search filters"><form className="filter-grid" key={search.toString().replace(/(?:^|&)page=\d+/,'')} onSubmit={submit}>
      <Field label="Full-text search"><input name="q" defaultValue={params.q} maxLength={240} placeholder="Search message, ID, IP or user"/></Field>
      <Select name="severity" label="Severity" blank="All severities" value={params.severity} items={severityLevels}/>
      <Select name="source_id" label="Source" blank="All sources" value={params.source_id} items={(sources.data ?? []).map(s => ({ value: s.id, label: s.name }))}/>
      <Field label="Hostname"><input name="hostname" maxLength={160} defaultValue={params.hostname}/></Field>
      <Field label="Username"><input name="username" maxLength={160} defaultValue={params.username}/></Field>
      <Field label="Category"><input name="category" maxLength={60} defaultValue={params.category}/></Field>
      <Field label="From (UTC)"><input name="start" type="datetime-local" defaultValue={params.start}/></Field>
      <Field label="To (UTC)"><input name="end" type="datetime-local" defaultValue={params.end}/></Field>
      <Select name="ascending" label="Sort order" value={params.ascending ?? 'false'} items={[{ value: 'false', label: 'Newest first' }, { value: 'true', label: 'Oldest first' }]}/>
      <div className="actions"><button className="btn primary">Apply filters</button><button className="btn ghost" type="button" onClick={() => setSearch('')}>Clear</button></div>
    </form>{!!saved.data?.length && <div className="saved"><strong>Saved searches</strong>{saved.data.map(item => <span key={item.id}><button className="btn secondary" onClick={() => setSearch(queryString(item.filters))}>{item.name}</button><button className="icon-btn" aria-label={'Delete ' + item.name} onClick={() => action.run(() => api('/saved-searches/' + item.id, { method: 'DELETE', csrf: session.csrf }))}>×</button></span>)}</div>}</Panel>}
    <Panel title={mode === 'live' ? 'Event stream' : 'Matching events'} note={paused ? 'Live view paused' : 'Select an event to review its context.'}>
      {data.isPending && !paused && <Loading/>}{data.error && <Feedback error={errorText(data.error)}/>}
      {visible && (visible.items.length ? <EventRows events={visible.items}/> : <Empty title="No matching events" text="Adjust your filters or import logs from a configured source."/>)}
      {visible && !paused && <Pager page={page} total={visible.total} setPage={value => setSearch(queryString({ ...params, page: value }))}/>}
    </Panel></>
}

export function EventDetail() {
  const { id } = useParams()
  const data = useData<SecurityEvent>('/events/' + id)
  const row = data.data
  return <><PageTitle title={'Event #' + id} detail="Inspect the normalized record and its collection context."><Link className="btn secondary" to="/logs">Back to Log Explorer</Link></PageTitle>
    {data.isPending && <Loading/>}{data.error && <Feedback error={errorText(data.error)}/>}
    {row && <><Panel title={row.message} extra={<Badge tone={row.severity}>{row.severity}</Badge>}><dl className="facts">{Object.entries({ Timestamp: time(row.timestamp), Ingested: time(row.ingested), Source: row.source, Origin: eventOrigins[row.origin], Hostname: row.hostname, 'Source IP': row.source_ip, Username: row.username, Category: row.category, Action: row.action, Outcome: row.outcome, 'Source event ID': row.event_id }).map(([k,v]) => <div key={k}><dt>{k}</dt><dd>{v || '—'}</dd></div>)}</dl></Panel>
    <Panel title="Normalized metadata"><pre>{JSON.stringify(row.metadata, null, 2)}</pre></Panel>
    <Panel title="Raw record" note="Stored records are filtered for common sensitive fields.">{row.raw ? <pre>{JSON.stringify(row.raw, null, 2)}</pre> : <Empty title="Raw record unavailable" text="Raw record access requires analyst permissions."/ >}</Panel></>}
  </>
}

type ImportResult = { inserted: number; duplicates: number; alerts: number; errors: { row: number; error: string }[] }

export function Sources({ session }: { session: Session }) {
  const data = useData<Source[]>('/sources')
  const action = useAction()
  const [result, setResult] = useState<ImportResult>()
  const [token, setToken] = useState('')
  const admin = session.user.role === 'SUPER_ADMIN'
  const analyst = ranks[session.user.role] >= 1
  async function add(event: FormEvent<HTMLFormElement>, close: () => void) {
    const values = formValues(event)
    const created = await action.run(() => api<Source>('/sources', { method: 'POST', csrf: session.csrf, body: { ...values, collector: values.collector === 'on' } }), 'Log source created.')
    if (created) { setToken(created.collector_token ?? ''); close() }
  }
  async function send(event: FormEvent<HTMLFormElement>, close: () => void) {
    event.preventDefault()
    const values = new FormData(event.currentTarget)
    const file = values.get('file')
    const pasted = String(values.get('paste') ?? '').trim()
    const payload = file instanceof File && file.size ? file : pasted
    if (!payload) { await action.run(async () => { throw new Error('Select a file or paste records.') }); return }
    const imported = await action.run(() => api<ImportResult>('/sources/' + values.get('source') + '/import?format=' + values.get('format'), {
      method: 'POST', csrf: session.csrf, raw: true, body: payload,
    }), 'Import processed.')
    if (imported) { setResult(imported); close() }
  }
  async function update(source: Source, rotate: boolean, close?: () => void) {
    const updated = await action.run(() => api<Source>('/sources/' + source.id, { method: 'PATCH', csrf: session.csrf, body: { enabled: rotate ? source.enabled : !source.enabled, rotate } }), rotate ? 'Collector key rotated.' : 'Source updated.')
    if (updated) { setToken(updated.collector_token ?? ''); close?.() }
  }
  return <><PageTitle title="Log Sources" detail="Configure collectors, review source health and import event batches.">
    {analyst && <Modal title="Import logs" description="Upload up to 500 records or 2 MiB per batch." trigger={<button className="btn primary" disabled={!data.data?.some(s => s.enabled && !s.collector)}><Upload size={16}/> Import logs</button>}>{close => <form className="form-stack" onSubmit={event => send(event, close)}><Feedback error={action.error}/><Select name="source" label="Source" items={(data.data ?? []).filter(s => s.enabled && !s.collector).map(s => ({ value: s.id, label: s.name }))}/><Select name="format" label="File format" items={['json','csv','syslog']}/><Field label="File"><input type="file" name="file" accept=".json,.csv,.log,.txt"/></Field><Field label="Or paste records"><textarea name="paste" rows={5}/></Field><button className="btn primary" disabled={action.pending}>Import</button></form>}</Modal>}
    {admin && <Modal title="Create log source" description="Issue a dedicated collector key for sources that forward events." trigger={<button className="btn secondary"><Plus size={16}/> Add source</button>}>{close => <form className="form-stack" onSubmit={event => add(event, close)}><Feedback error={action.error}/><Field label="Source name"><input name="name" maxLength={80} required/></Field><Select label="Source type" name="kind" items={['json','csv','windows','linux','syslog']}/><label className="check"><input name="collector" type="checkbox"/> Issue collector key</label><button className="btn primary" disabled={action.pending}>Create source</button></form>}</Modal>}
  </PageTitle>
  <Feedback error={action.error} notice={action.notice}/>
  {token && <Panel title="Collector key" note="Save this key securely. It is shown once."><div className="actions"><code className="wrap">{token}</code><button className="btn secondary" onClick={() => setToken('')}>Hide key</button></div></Panel>}
  {result && <Panel title="Import result" note={result.inserted + ' stored · ' + result.duplicates + ' duplicate · ' + result.alerts + ' alerts · ' + result.errors.length + ' rejected'}>{result.errors.length > 0 && <ul>{result.errors.map(row => <li key={row.row}>Row {row.row} · {row.error}</li>)}</ul>}<Link className="btn secondary" to="/live-events">Review ingested events</Link></Panel>}
  <Panel title="Source inventory" note="Activity reflects collector API contact or a manual import in the past five minutes.">{data.isPending && <Loading/>}{data.error && <Feedback error={errorText(data.error)}/>}
    {data.data?.length ? <Table labels={['Source','Type','Status','Last contact / import','Actions']}>{data.data.map(row => <tr key={row.id}><td><strong>{row.name}</strong><small>{row.collector ? 'Authenticated collector' : 'Manual import'}</small></td><td>{row.kind}</td><td><Badge tone={row.active ? 'green' : ''}>{row.enabled ? row.active ? 'Active' : 'Idle' : 'Disabled'}</Badge></td><td className="mono nowrap">{time(row.last_seen)}{row.collector && <small>{readerStates[row.reader_health]}</small>}</td><td><div className="actions"><Link className="btn ghost" to={'/logs?source_id=' + row.id}>View logs</Link>{admin && <><button className="btn secondary" disabled={action.pending} onClick={() => update(row, false)}>{row.enabled ? 'Disable' : 'Enable'}</button>{row.collector && <Modal title="Rotate collector key?" description="Update the collector with the new key to resume forwarding." trigger={<button className="btn ghost">Rotate key</button>}>{close => <><Feedback error={action.error}/><button className="btn primary" disabled={action.pending} onClick={() => update(row, true, close)}>Rotate collector key</button></>}</Modal>}</>}</div></td></tr>)}</Table> : data.data && <Empty title="No sources configured" text={admin ? 'Add a source to start collecting telemetry.' : 'Ask an administrator to configure a source.'}/>}
  </Panel></>
}
