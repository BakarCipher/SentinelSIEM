import { type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, errorText, number, queryString, readerStates, time, type Page, type Session, type Source, type User } from './api'
import { Badge, Empty, Feedback, Field, formValues, Loading, Modal, PageTitle, Pager, Panel, SearchForm, Select, Table, useAction, useData } from './ui'

const roles = ['VIEWER', 'SOC_ANALYST', 'SOC_MANAGER']
export function Users({ session, staff = false }: { session: Session; staff?: boolean }) {
  const [search, setSearch] = useSearchParams()
  const q = search.get('q') ?? ''
  const role = search.get('role') ?? ''
  const page = Number(search.get('page') || 1)
  const data = useData<Page<User>>('/admin/users' + queryString({ staff, q, role, page }))
  const action = useAction()
  const admin = session.user.role === 'SUPER_ADMIN'
  async function add(event: FormEvent<HTMLFormElement>, close: () => void) {
    const body = formValues(event)
    const result = await action.run(() => api('/admin/users', { method: 'POST', csrf: session.csrf, body }), 'Staff invitation sent.')
    if (result) close()
  }
  const update = (row: User, body: object) => action.run(() => api('/admin/users/' + row.id, { method: 'PATCH', csrf: session.csrf, body }), 'Account updated.')
  return <><PageTitle title={staff ? 'Staff Management' : 'User Management'} detail={staff ? 'Provision and manage analysts with access to investigations.' : 'Review accounts, assign roles and control access.'}>
    <Modal title="Invite staff" description="An email link lets the recipient activate the account and set a password." trigger={<button className="btn primary">Invite staff</button>}>{close => <form className="form-stack" onSubmit={event => add(event, close)}><Feedback error={action.error}/><Field label="Full name"><input name="name" required maxLength={120}/></Field><Field label="Username"><input name="username" required minLength={3} maxLength={40}/></Field><Field label="Email"><input name="email" type="email" required/></Field><Select label="Role" name="role" value="SOC_ANALYST" items={admin ? roles : ['SOC_ANALYST']}/><button className="btn primary" disabled={action.pending}>Send invitation</button></form>}</Modal>
  </PageTitle>
  <Panel title="Account directory" extra={admin && <Link className="btn ghost" to="/admin/audit?q=login">Login activity</Link>}>
    <Feedback error={action.error || (data.error ? errorText(data.error) : '')} notice={action.notice}/>
    <form className="filter-grid compact" onSubmit={e => setSearch(queryString(formValues(e)))}><Field label="Search"><input name="q" defaultValue={q} maxLength={100}/></Field><Select name="role" label="Role" blank="All roles" value={role} items={admin ? [...roles,'SUPER_ADMIN'] : ['SOC_ANALYST']}/><button className="btn secondary">Apply filters</button></form>
    {data.isPending && <Loading/>}{data.data?.items.length ? <Table labels={['Account','Role','State','Actions']}>{data.data.items.map(row => <tr key={row.id}><td><strong>{row.name}</strong><small>{row.username} · {row.email}</small></td><td>{row.role}</td><td><Badge tone={row.blocked ? 'high' : row.verified ? 'green' : ''}>{row.blocked ? 'Blocked' : row.verified ? 'Active' : 'Pending'}</Badge></td><td>{row.role !== 'SUPER_ADMIN' && row.id !== session.user.id && <div className="actions">
      <Modal title={row.blocked ? 'Restore account access?' : 'Block account?'} description={row.blocked ? 'The user can sign in after access is restored.' : 'This immediately revokes active sessions.'} trigger={<button className="btn secondary">{row.blocked ? 'Unblock' : 'Block'}</button>}>{close => <><Feedback error={action.error}/><button className={row.blocked ? 'btn primary' : 'btn danger'} disabled={action.pending} onClick={async () => { if (await update(row, { blocked: !row.blocked })) close() }}>{row.blocked ? 'Restore access' : 'Block account'}</button></>}</Modal>
      {admin && <><Modal title="Assign role" description="The account must sign in again after a role change." trigger={<button className="btn ghost">Change role</button>}>{close => <form className="form-stack" onSubmit={async e => { if (await update(row, formValues(e))) close() }}><Feedback error={action.error}/><Select label="Role" name="role" value={row.role} items={roles}/><button className="btn primary" disabled={action.pending}>Save role</button></form>}</Modal>
      <button className="btn ghost" disabled={row.blocked || action.pending} onClick={() => action.run(() => api('/admin/users/' + row.id + '/reset', { method: 'POST', csrf: session.csrf }), 'Account recovery link sent.')}>Send reset link</button></>}
    </div>}</td></tr>)}</Table> : data.data && <Empty title="No matching accounts"/>}
    {data.data && <Pager page={page} total={data.data.total} setPage={value => setSearch(queryString({ q, role, page: value }))}/>}
  </Panel></>
}

type HealthData = { api: string; database: string; database_engine: string; processing: string; queue_depth: number | null;
  events_per_minute: number; storage_bytes: number; retention_days: number; sources: Source[];
  errors: { source_id: string; detail: string; created: string }[] }
export function Health({ session }: { session: Session }) {
  const data = useData<HealthData>('/admin/health')
  const action = useAction()
  const health = data.data
  return <><PageTitle title="System Health" detail="Review ingestion, database availability, source health and retention."/><Feedback error={action.error || (data.error ? errorText(data.error) : '')} notice={action.notice}/>{data.isPending && <Loading/>}
  {health && <><Panel title="Service status"><dl className="facts">{Object.entries({ API: health.api, Database: health.database + ' · ' + health.database_engine, Processing: health.processing, 'Queue depth': health.queue_depth ?? 'No queue configured', 'Events / minute': health.events_per_minute, 'Storage bytes': number(health.storage_bytes) }).map(([label,value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl></Panel>
  <Panel title="Retention" note="Set the age limit for event and raw record storage."><form className="inline-form" onSubmit={e => { const { days } = formValues(e); return action.run(() => api('/admin/retention', { method: 'PUT', csrf: session.csrf, body: { days: Number(days) } }), 'Retention policy saved.') }}><Field label="Retention days"><input key={health.retention_days} name="days" type="number" min={1} max={3650} defaultValue={health.retention_days} required/></Field><button className="btn primary" disabled={action.pending}>Save policy</button>
  <Modal title="Run retention cleanup?" description="This permanently deletes expired normalized and raw events." trigger={<button className="btn secondary" type="button">Run cleanup</button>}>{close => <><Feedback error={action.error}/><button className="btn danger" disabled={action.pending} onClick={async () => { if (await action.run(() => api('/admin/retention/run', { method: 'POST', csrf: session.csrf }), 'Retention cleanup finished.')) close() }}>Delete expired events</button></>}</Modal></form></Panel>
  <Panel title="Source health" extra={<Link className="btn secondary" to="/sources">Log Sources</Link>}>{health.sources.length ? <Table labels={['Source','Status','Last contact / import','Collector reader']}>{health.sources.map(row => <tr key={row.id}><td>{row.name}</td><td><Badge tone={row.active ? 'green' : ''}>{row.active ? 'Active' : row.enabled ? 'Idle' : 'Disabled'}</Badge></td><td>{time(row.last_seen)}</td><td>{row.collector ? readerStates[row.reader_health] : '—'}</td></tr>)}</Table> : <Empty title="No source health records"/>}</Panel>
  <Panel title="Recent collector errors">{health.errors.length ? <Table labels={['Source','Detail','Time']}>{health.errors.map((row,index) => <tr key={index}><td>{row.source_id}</td><td className="wrap">{row.detail}</td><td>{time(row.created)}</td></tr>)}</Table> : <Empty title="No collector rejections recorded"/>}</Panel></>}
  </>
}
type Audit = { id: number; actor: string; action: string; target: string; detail: string; created: string }
export function AuditLog() {
  const [search, setSearch] = useSearchParams()
  const q = search.get('q') ?? ''
  const page = Number(search.get('page') || 1)
  const data = useData<Page<Audit>>('/admin/audit' + queryString({ q, page }))
  return <><PageTitle title="Audit Logs" detail="Review security-relevant actions and account activity."/><Panel title="Audit trail" extra={<SearchForm key={q} initial={q} label="Filter by actor or action" onSearch={value => setSearch(queryString({ q: value }))}/>}>
    {data.isPending && <Loading/>}{data.error && <Feedback error={errorText(data.error)}/>}
    {data.data?.items.length ? <Table labels={['Time','Actor','Action','Target','Detail']}>{data.data.items.map(row => <tr key={row.id}><td className="mono nowrap">{time(row.created)}</td><td>{row.actor}</td><td className="mono">{row.action}</td><td>{row.target}</td><td className="wrap">{row.detail}</td></tr>)}</Table> : data.data && <Empty title="No matching audit records"/>}
    {data.data && <Pager page={page} size={50} total={data.data.total} setPage={value => setSearch(queryString({ q, page: value }))}/>}</Panel></>
}
