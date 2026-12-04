import { useState, type FormEvent } from 'react'
import { Download, Plus, Upload } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, download, errorText, ranks, severityLevels, time, type Session, type Source } from './api'
import { Badge, DetailLink, Empty, Feedback, Field, formValues, Loading, Modal, PageTitle, Panel, Select, Table, useAction, useData } from './ui'

type Condition = { field: string; op: string; value: string }
type Rule = { id: number; name: string; description: string; severity: string; enabled: boolean; builtin: boolean; conditions: Condition[];
  followup: Condition[]; threshold: number; window_seconds: number; group_by: string; suppress_seconds: number; source_id: number | null; distinct_by: string | null; mitre: string }
type RuleMatch = { id?: number; group: string; trigger: number; evidence: number[]; created?: string }
const ruleExample = JSON.stringify([{ field: 'category', op: 'eq', value: 'authentication' }, { field: 'outcome', op: 'eq', value: 'failure' }], null, 2)

function RuleEditor({ session, rule }: { session: Session; rule?: Rule }) {
  const action = useAction()
  const sources = useData<Source[]>('/sources')
  async function save(event: FormEvent<HTMLFormElement>, close: () => void) {
    const values = formValues(event)
    const result = await action.run(() => api(rule ? '/rules/' + rule.id : '/rules', {
      method: rule ? 'PUT' : 'POST', csrf: session.csrf, body: {
        ...values, enabled: values.enabled === 'on', source_id: values.source_id ? Number(values.source_id) : null,
        distinct_by: values.distinct_by || null, conditions: JSON.parse(values.conditions), followup: JSON.parse(values.followup || '[]'),
        threshold: Number(values.threshold), window_seconds: Number(values.window_seconds), suppress_seconds: Number(values.suppress_seconds),
      },
    }))
    if (result) close()
  }
  return <Modal title={rule ? 'Edit rule' : 'Create rule'} description="Conditions support exact and contains comparisons. Optional follow-up conditions trigger a sequence." trigger={<button className={rule ? 'btn secondary' : 'btn primary'}>{!rule && <Plus size={16}/>} {rule ? 'Edit' : 'Create rule'}</button>}>{close => <form className="form-stack" onSubmit={event => save(event, close)}><Feedback error={action.error}/>
    <Field label="Name"><input name="name" defaultValue={rule?.name} maxLength={120} required/></Field>
    <Field label="Description"><textarea name="description" defaultValue={rule?.description} maxLength={2000} required/></Field>
    <div className="form-columns"><Select name="severity" label="Severity" value={rule?.severity ?? 'medium'} items={severityLevels}/><Select name="source_id" label="Source scope" blank="All sources" value={String(rule?.source_id ?? '')} items={(sources.data ?? []).map(row => ({ value: row.id, label: row.name }))}/></div>
    <Field label="Conditions (JSON)"><textarea className="mono" name="conditions" rows={6} defaultValue={rule ? JSON.stringify(rule.conditions, null, 2) : ruleExample} required/></Field>
    <Field label="Follow-up conditions (JSON)"><textarea className="mono" name="followup" rows={3} defaultValue={JSON.stringify(rule?.followup ?? [], null, 2)}/></Field>
    <div className="form-columns">{[['threshold','Threshold',rule?.threshold ?? 1,1,500],['window_seconds','Window (seconds)',rule?.window_seconds ?? 300,1,86400],['suppress_seconds','Suppression (seconds)',rule?.suppress_seconds ?? 900,0,86400]].map(([key,label,value,min,max]) => <Field key={key} label={String(label)}><input name={String(key)} type="number" min={min} max={max} defaultValue={value} required/></Field>)}</div>
    <div className="form-columns"><Select name="group_by" label="Group by" value={rule?.group_by ?? 'source_id'} items={['source_id','hostname','source_ip','username']}/><Select name="distinct_by" label="Distinct count" blank="Count all events" value={rule?.distinct_by ?? ''} items={['hostname','source_ip','username']}/><Field label="MITRE ATT&CK ID"><input name="mitre" maxLength={40} defaultValue={rule?.mitre}/></Field></div>
    <label className="check"><input type="checkbox" name="enabled" defaultChecked={rule?.enabled ?? true}/> Enabled</label><button className="btn primary" disabled={action.pending}>Save rule</button></form>}</Modal>
}
function RuleHistory({ session, rule }: { session: Session; rule: Rule }) {
  const [test, setTest] = useState<RuleMatch[]>()
  const [scanned, setScanned] = useState(0)
  const [selected, setSelected] = useState(false)
  const query = useData<RuleMatch[]>('/rules/' + rule.id + '/matches', selected)
  const action = useAction()
  const rows = test ?? query.data ?? []
  return <Modal title={rule.name} description={rule.description} trigger={<button className="btn ghost" onClick={() => setSelected(true)}>Inspect</button>}>{() => <div className="form-stack"><Badge tone={rule.severity}>{rule.severity}</Badge><pre>{JSON.stringify({ conditions: rule.conditions, followup: rule.followup, threshold: rule.threshold, group_by: rule.group_by, distinct_by: rule.distinct_by, window_seconds: rule.window_seconds, suppress_seconds: rule.suppress_seconds, source_id: rule.source_id, mitre: rule.mitre }, null, 2)}</pre>
    {ranks[session.user.role] >= 1 && <form className="inline-form" onSubmit={async e => { const fields = formValues(e); const result = await action.run(() => api<{ scanned: number; matches: RuleMatch[] }>('/rules/' + rule.id + '/test?limit=' + fields.limit, { method: 'POST', csrf: session.csrf }), '', false); if (result) { setTest(result.matches); setScanned(result.scanned) } }}><Field label="Recent events to test"><input name="limit" type="number" min={1} max={500} defaultValue={100} required/></Field><button className="btn secondary" disabled={action.pending}>Run historical test</button></form>}
    <Feedback error={action.error || (query.error ? errorText(query.error) : '')}/><h3>{test ? 'Test results · ' + scanned + ' events scanned' : 'Match history'}</h3>
    {test && <button className="btn ghost" onClick={() => setTest(undefined)}>Back to match history</button>}
    {rows.length ? <div className="link-list">{rows.map((row,i) => <div key={row.id ?? i}><strong>{row.group}</strong> · {row.evidence.length} evidence records{row.trigger && <DetailLink to={'/logs/' + row.trigger}>Event #{row.trigger}</DetailLink>}</div>)}</div> : <Empty title="No matching events"/>}</div>}</Modal>
}
export function Detections({ session }: { session: Session }) {
  const query = useData<Rule[]>('/rules')
  const action = useAction()
  const manager = ranks[session.user.role] >= 2
  return <><PageTitle title="Detection Rules" detail="Manage structured rules, test historical events and review matching evidence.">{manager && <RuleEditor session={session}/>}</PageTitle>
    <Panel title="Rule library" note="Rules surface indicators for analyst review."><Feedback error={action.error || (query.error ? errorText(query.error) : '')}/>{query.isPending && <Loading/>}
    {query.data?.length ? <Table labels={['Rule','Severity','Threshold / window','Status','Actions']}>{query.data.map(rule => <tr key={rule.id}><td><strong>{rule.name}</strong><small>{rule.builtin ? 'Built-in' : 'Custom'}{rule.mitre ? ' · ' + rule.mitre : ''}</small></td><td><Badge tone={rule.severity}>{rule.severity}</Badge></td><td className="mono">{rule.threshold} / {rule.window_seconds}s</td><td><Badge tone={rule.enabled ? 'green' : ''}>{rule.enabled ? 'Enabled' : 'Disabled'}</Badge></td><td><div className="actions"><RuleHistory session={session} rule={rule}/>{manager && <>{!rule.builtin && <RuleEditor session={session} rule={rule}/>}<button className="btn secondary" disabled={action.pending} onClick={() => action.run(() => api('/rules/' + rule.id, { method: 'PUT', csrf: session.csrf, body: { ...rule, enabled: !rule.enabled } }))}>{rule.enabled ? 'Disable' : 'Enable'}</button></>}</div></td></tr>)}</Table> : query.data && <Empty title="No rules configured"/>}</Panel></>
}

type Indicator = { id: number; kind: string; value: string; source: string; confidence: number; expires: string | null; notes: string }
type IndicatorMatch = { indicator_id: number; event_id: number; value: string; kind: string; hostname: string; created: string }
export function Intelligence({ session }: { session: Session }) {
  const inventory = useData<Indicator[]>('/intel')
  const matches = useData<IndicatorMatch[]>('/intel/matches')
  const action = useAction()
  async function upload(event: FormEvent<HTMLFormElement>, close: () => void) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const file = fields.get('file')
    const result = await action.run(async () => {
      if (file instanceof File && file.size > 2 * 1024 * 1024) throw new Error('Choose a file under 2 MiB.')
      const raw = file instanceof File && file.size ? await file.text() : String(fields.get('paste'))
      return api<{ imported: number }>('/intel/import', { method: 'POST', csrf: session.csrf, body: JSON.parse(raw) })
    }, 'Indicators imported.')
    if (result) close()
  }
  return <><PageTitle title="Threat Intelligence" detail="Manage local indicators and investigate matches on incoming events.">
    {ranks[session.user.role] >= 1 && <Modal title="Import indicators" description="Upload or paste a JSON array of IP, domain and hash indicators." trigger={<button className="btn primary"><Upload size={16}/> Import indicators</button>}>{close => <form className="form-stack" onSubmit={event => upload(event, close)}><Feedback error={action.error}/><Field label="JSON file"><input type="file" accept=".json" name="file"/></Field><Field label="Or paste JSON"><textarea className="mono" rows={6} name="paste" defaultValue={JSON.stringify([{ kind: 'ip', value: '192.0.2.10', source: 'Local test', confidence: 75, notes: 'Synthetic documentation address' }], null, 2)}/></Field><button className="btn primary" disabled={action.pending}>Import</button></form>}</Modal>}
  </PageTitle><Feedback notice={action.notice}/>
  <Panel title="Indicator inventory">{inventory.isPending && <Loading/>}{inventory.error && <Feedback error={errorText(inventory.error)}/>}
    {inventory.data?.length ? <Table labels={['Indicator','Type','Source','Confidence','Expires','Notes']}>{inventory.data.map(row => <tr key={row.id}><td className="mono wrap">{row.value}</td><td>{row.kind}</td><td>{row.source}</td><td>{row.confidence}%</td><td>{time(row.expires)}</td><td>{row.notes}</td></tr>)}</Table> : inventory.data && <Empty title="No local indicators"/>}</Panel>
  <Panel title="Indicator matches" note="Exact matches recorded when an active indicator appears in an ingested event.">{matches.isPending && <Loading/>}{matches.error && <Feedback error={errorText(matches.error)}/>}
    {matches.data?.length ? <Table labels={['Indicator','Host','Matched','Evidence']}>{matches.data.map(row => <tr key={row.indicator_id + ':' + row.event_id}><td className="mono wrap">{row.value}</td><td>{row.hostname || '—'}</td><td>{time(row.created)}</td><td><DetailLink to={'/logs/' + row.event_id}>Event #{row.event_id}</DetailLink></td></tr>)}</Table> : matches.data && <Empty title="No indicator matches recorded"/>}</Panel></>
}

const reportTypes = [['executive','SOC Executive Summary'],['events','Security Event Analysis'],['detections','Detection & Alert Summary'],['incident','Incident Investigation Report'],['authentication','Authentication Security Report'],['intelligence','Threat Intelligence Matches'],['analyst','Analyst Activity Report']]
type Report = { id: number; kind: string; title: string; scope: { range: string; format: string }; created: string }
export function Reports({ session }: { session: Session }) {
  const [params] = useSearchParams()
  const [kind, setKind] = useState(params.has('incident_id') ? 'incident' : 'executive')
  const data = useData<Report[]>('/reports')
  const action = useAction()
  function generate(event: FormEvent<HTMLFormElement>) {
    const fields = formValues(event)
    return action.run(() => download('/reports/generate?format=' + fields.format, { method: 'POST', csrf: session.csrf,
      body: { kind, days: Number(fields.days), incident_id: fields.incident_id ? Number(fields.incident_id) : null },
    }), 'Report downloaded.')
  }
  return <><PageTitle title="Reports" detail="Create branded reports from stored events, alerts and investigations."/>
  <Panel title="Generate report" note="Date ranges use UTC. Incident reports can target a single case." className="form-panel"><Feedback error={action.error} notice={action.notice}/>
    <form className="form-stack" onSubmit={generate}><Select label="Report type" items={reportTypes.filter(([value]) => value !== 'analyst' || ranks[session.user.role] >= 2).map(([value,label]) => ({ value, label }))} value={kind} onChange={setKind}/>
    <Field label="Lookback days"><input name="days" type="number" min={1} max={365} defaultValue={7} required/></Field>
    {kind === 'incident' && <Field label="Incident ID (optional)"><input name="incident_id" type="number" min={1} defaultValue={params.get('incident_id') ?? ''}/></Field>}
    <Select label="Format" name="format" items={ranks[session.user.role] >= 1 ? ['pdf','csv'] : ['pdf']}/><button className="btn primary" disabled={action.pending}><Download size={16}/> Generate and download</button></form></Panel>
  <Panel title="Your report history" note="History records the scope and format of each generated export.">{data.isPending && <Loading/>}{data.error && <Feedback error={errorText(data.error)}/>}
    {data.data?.length ? <Table labels={['Report','Scope','Format','Generated']}>{data.data.map(row => <tr key={row.id}><td><strong>{row.title}</strong></td><td>{row.scope.range}</td><td>{row.scope.format.toUpperCase()}</td><td>{time(row.created)}</td></tr>)}</Table> : data.data && <Empty title="No reports generated" text="Reports are downloaded when you generate them."/>}</Panel>
    <Link className="text-button" to="/dashboard">Back to SOC Overview</Link></>
}
