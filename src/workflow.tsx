import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { Plus } from 'lucide-react'
import { api, errorText, queryString, ranks, severityLevels, time, type Page, type Session, type WorkItem } from './api'
import { Badge, DetailLink, Empty, Feedback, Field, formValues, Loading, Modal, PageTitle, Pager, Panel, Select, Table, useAction, useData } from './ui'

const alertStatuses = ['New','Investigating','Escalated','Resolved','False Positive']
const incidentStatuses = ['Open','Triage','Investigating','Contained','Resolved','Closed']
type Staff = { id: number; name: string }

function CreateIncident({ session, alert }: { session: Session; alert?: WorkItem }) {
  const action = useAction()
  const nav = useNavigate()
  async function create(event: FormEvent<HTMLFormElement>, close: () => void) {
    const values = formValues(event)
    const result = await action.run(() => api<WorkItem>('/incidents', { method: 'POST', csrf: session.csrf, body: { ...values, alert_ids: alert ? [alert.id] : [] } }))
    if (result) { close(); nav('/incidents/' + result.id) }
  }
  return <Modal title="Create incident" description={alert ? 'Open an investigation with this alert linked as evidence.' : 'Open an investigation and record its initial scope.'} trigger={<button className="btn primary"><Plus size={16}/> Create incident</button>}>{close => <form className="form-stack" onSubmit={event => create(event, close)}><Feedback error={action.error}/><Field label="Title"><input name="title" maxLength={160} defaultValue={alert?.title} required/></Field><Field label="Description"><textarea name="description" rows={4} maxLength={4000} defaultValue={alert?.description} required/></Field><Select label="Severity" name="severity" value={alert?.severity ?? 'medium'} items={severityLevels}/><button className="btn primary" disabled={action.pending}>Open investigation</button></form>}</Modal>
}

export function Workflow({ session, incident = false }: { session: Session; incident?: boolean }) {
  const entity = incident ? 'incidents' : 'alerts'
  const [search, setSearch] = useSearchParams()
  const filters = Object.fromEntries(search)
  const page = Number(filters.page || 1)
  const data = useData<Page<WorkItem>>('/' + entity + queryString(filters))
  return <><PageTitle title={incident ? 'Incident Center' : 'Security Alerts'} detail={incident ? 'Track investigations, evidence and recorded response decisions.' : 'Triage detection indicators and review supporting evidence.'}>
    {incident && ranks[session.user.role] >= 1 && <CreateIncident session={session}/>}
  </PageTitle>
  <section className={incident ? "queue-panel incident" : "queue-panel"}><Panel title={incident ? 'Investigation queue' : 'Alert queue'}><form className="filter-grid compact" onSubmit={e => setSearch(queryString(formValues(e)))}>
    <Field label="Search"><input name="q" placeholder={incident ? 'Search incidents' : 'Search alerts'} defaultValue={filters.q} maxLength={160}/></Field>
    <Select name="status" label="Status" blank="All statuses" value={filters.status} items={incident ? incidentStatuses : alertStatuses}/>
    <Select name="severity" label="Severity" blank="All severities" value={filters.severity} items={severityLevels}/>
    <button className="btn primary">Apply filters</button>
  </form>
  {data.isPending && <Loading/>}{data.error && <Feedback error={errorText(data.error)}/>}
  {data.data?.items.length ? <Table labels={['Record','Severity','Status','Opened','Actions']}>{data.data.items.map(row => <tr key={row.id}><td><strong>{row.title}</strong><small className="mono">#{row.id}{row.hostname ? ' · ' + row.hostname : ''}</small></td><td><Badge tone={row.severity}>{row.severity}</Badge></td><td><Badge>{row.status}</Badge></td><td className="mono nowrap">{time(row.created)}</td><td><DetailLink to={'/' + entity + '/' + row.id}>Review</DetailLink></td></tr>)}</Table> : data.data && <Empty title={incident ? 'No incidents in this view' : 'No alerts in this view'} text={incident ? 'Open an investigation or select an alert to create a linked incident.' : 'Alerts appear when a detection rule matches stored events.'}/>}
  {data.data && <Pager page={page} total={data.data.total} setPage={value => setSearch(queryString({ ...filters, page: value }))}/>}
  </Panel></section></>
}

export function WorkflowDetail({ session, incident = false }: { session: Session; incident?: boolean }) {
  const { id } = useParams()
  const entity = incident ? 'incidents' : 'alerts'
  const endpoint = '/' + entity + '/' + id
  const data = useData<WorkItem>(endpoint)
  const row = data.data
  const canEdit = !!row && (ranks[session.user.role] >= 2 || session.user.role === 'SOC_ANALYST' && [null, session.user.id].includes(row.assigned_to))
  const staff = useData<Staff[]>('/staff-options', canEdit && ranks[session.user.role] >= 2)
  const action = useAction()
  const [version, setVersion] = useState(0)
  async function update(event: FormEvent<HTMLFormElement>) {
    const values = formValues(event)
    const result = await action.run(() => api(endpoint, { method: 'PATCH', csrf: session.csrf, body: {
      ...values, assigned_to: values.assigned_to ? Number(values.assigned_to) : null,
    } }), 'Investigation updated.')
    if (result) setVersion(version + 1)
  }
  return <><PageTitle title={row?.title ?? (incident ? 'Incident ' : 'Alert ') + '#' + id} detail={(incident ? 'Incident' : 'Detection indicator') + ' #' + id}>
    <Link className="btn secondary" to={'/' + entity}>Back to queue</Link>
    {!incident && row && ranks[session.user.role] >= 1 && <CreateIncident session={session} alert={row}/>}
    {incident && row && <Link className="btn secondary" to={'/reports?incident_id=' + row.id}>Generate report</Link>}
  </PageTitle><Feedback error={action.error || (data.error ? errorText(data.error) : '')} notice={action.notice}/>
  {data.isPending && <Loading/>}
  {row && <><Panel title={incident ? 'Case overview' : 'Detection overview'} extra={<Badge tone={row.severity}>{row.severity}</Badge>}><p>{row.description}</p><dl className="facts">{Object.entries({ Status: row.status, Opened: time(row.created), 'Assigned user': row.assigned_to ?? 'Unassigned', ...(incident ? {} : { Host: row.hostname || '—', Username: row.username || '—', Rule: row.rule_id || '—', 'Confidence estimate': row.confidence === undefined ? '—' : Math.round(row.confidence * 100) + '%' }) }).map(([key,value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>{incident && row.resolution && <p>{row.resolution}</p>}</Panel>
    <div className="dashboard-grid equal"><Panel title={incident ? 'Linked alerts' : 'Evidence'} note={incident ? 'Alerts attached to this investigation.' : 'Normalized events that contributed to this rule match.'}>
      {incident ? row.alerts?.length ? <div className="link-list">{row.alerts.map(alert => <DetailLink key={alert.id} to={'/alerts/' + alert.id}>#{alert.id} {alert.title}</DetailLink>)}</div> : <Empty title="No linked alerts"/> :
      row.evidence?.length ? <div className="link-list">{row.evidence.map(key => <DetailLink key={key} to={'/logs/' + key}>Event #{key}</DetailLink>)}</div> : <Empty title="No linked evidence"/>}
    </Panel><Panel title="Timeline">{row.timeline?.length ? <ol className="timeline">{row.timeline.map((item,i) => <li key={i}><small>{time(item.created)} · {item.actor}</small><div>{item.text}</div></li>)}</ol> : <Empty title="No analyst updates recorded"/>}</Panel></div>
    {canEdit && <Panel title="Update investigation" note={incident ? 'Contained records an analyst workflow decision.' : 'Confirm context before escalating a detection indicator.'}><form className="form-stack" key={version} onSubmit={update}>
      <Select name="status" label="Status" value={row.status} items={incident ? incidentStatuses : alertStatuses}/>
      <Select name="assigned_to" label="Assigned analyst" value={String(row.assigned_to ?? '')} blank="Unassigned" items={session.user.role === 'SOC_ANALYST' ? [{ value: session.user.id, label: session.user.name }] : (staff.data ?? (row.assigned_to ? [{ id: row.assigned_to, name: 'User ' + row.assigned_to }] : [])).map(user => ({ value: user.id, label: user.name }))}/>
      <Field label="Add note"><textarea name="note" rows={3} maxLength={4000}/></Field>
      {incident && <Field label="Resolution notes"><textarea name="resolution" rows={3} maxLength={6000} defaultValue={row.resolution}/></Field>}
      <button className="btn primary" disabled={action.pending}>Save changes</button>
    </form></Panel>}
  </>}
  </>
}
