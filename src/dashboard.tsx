import { useState } from 'react'
import { Activity, Bell, CircleAlert, Database, FileText, Fingerprint, Radio, ScanLine } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { motion, useReducedMotion } from 'motion/react'
import { Link } from 'react-router-dom'
import { errorText, number, time, type SecurityEvent } from './api'
import { Empty, Feedback, Loading, PageTitle, Panel, useData } from './ui'
import { EventRows } from './event-rows'

const metrics = [
  ['total','Total events',Database,'accent'], ['events_24h','Events in last 24 hours',Activity,'info'],
  ['sources','Active log sources',Radio,'green'], ['high_alerts','High-severity alerts',Bell,'high'],
  ['open_incidents','Open incidents',CircleAlert,'medium'], ['rules','Detection rules enabled',ScanLine,'analysis'],
  ['per_minute','Events per minute',FileText,'accent'], ['failed_auth','Failed authentication events',Fingerprint,'medium'],
] as const

type Bucket = { name: string; value: number }
type Trend = { name: string; events: number; success: number; failure: number; detections: number }
type Overview = { kpis: Record<typeof metrics[number][0], number>; trend: Trend[]; activity: SecurityEvent[]
  severity: Bucket[]; sources: Bucket[]; ips: Bucket[]; alert_categories: Bucket[]; incident_status: Bucket[]; updated: string }

function TrendChart({ data, keys, hours }: { data: Trend[]; keys: (keyof Omit<Trend,'name'>)[]; hours: number }) {
  const reduce = useReducedMotion()
  const labels = { events: 'Events', success: 'Successful', failure: 'Failed', detections: 'Matches' }
  const colors = { events: 'var(--accent)', success: 'var(--success)', failure: 'var(--critical)', detections: 'var(--secondary)' }
  const tick = (value: string) => new Date(value).toLocaleString([], hours > 24 ? { month: 'short', day: 'numeric' } : { hour: 'numeric' })
  if (!data.some(point => keys.some(key => point[key]))) return <Empty title="No activity in this interval" text="Change the time range or import telemetry to populate this chart."/>
  return <><div className="chart-legend">{keys.map(key => <span key={key}><i className={key === 'failure' ? 'chart-legend-failure' : undefined} style={{ background: colors[key] }}/>{labels[key]}</span>)}</div><div className="chart" role="img" aria-label={keys.map(key => labels[key]).join(' and ') + ' over time'}>
    <ResponsiveContainer width="100%" height="100%"><AreaChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}><CartesianGrid stroke="var(--line)" vertical={false}/><XAxis dataKey="name" tickFormatter={tick} minTickGap={18} tick={{ fill: 'var(--muted)', fontSize: 11 }} axisLine={false} tickLine={false}/><YAxis tick={{ fill: 'var(--muted)', fontSize: 11 }} allowDecimals={false} axisLine={false} tickLine={false}/><Tooltip labelFormatter={value => time(String(value))} contentStyle={{ background: 'var(--raised)', border: '1px solid var(--line)', borderRadius: 6 }}/>{keys.map(key => <Area key={key} name={labels[key]} type="monotone" dataKey={key} stroke={colors[key]} strokeWidth={2} strokeDasharray={key === 'failure' ? '4 3' : undefined} fill={colors[key]} fillOpacity={.09} isAnimationActive={!reduce}/>)}</AreaChart></ResponsiveContainer>
  </div></>
}
function Distribution({ values }: { values: Bucket[] }) {
  const maximum = Math.max(1, ...values.map(item => item.value))
  return values.length ? <ul className="distribution">{values.slice(0, 8).map(item => <li key={item.name}><div><span>{item.name}</span><strong>{number(item.value)}</strong></div><div className="bar-track"><i className={item.name} style={{ width: item.value / maximum * 100 + '%' }}/></div></li>)}</ul> : <Empty title="No data in scope" text="Activity will appear here as records become available."/>
}

export default function Dashboard({ analytics = false }: { analytics?: boolean }) {
  const [hours, setHours] = useState(24)
  const query = useData<Overview>('/overview?hours=' + hours)
  const data = query.data
  return <><PageTitle title={analytics ? 'Security analytics' : 'SOC Overview'} detail={analytics ? 'Compare patterns across telemetry, authentication and detections.' : 'Monitor telemetry, prioritize alerts and track active investigations.'}><select aria-label="Chart time range" value={hours} onChange={e => setHours(Number(e.target.value))}><option value="6">Last 6 hours</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option></select></PageTitle>
    {query.isPending && <Loading/>}{query.error && <Feedback error={errorText(query.error)}/>}
    {data && <>{!analytics && <div className="metric-grid">{metrics.map(([key,label,Icon,tone]) => <article className="metric" key={key}><span className={'tile-icon ' + tone}><Icon size={18}/></span><p>{label}</p><motion.strong key={data.kpis[key]} initial={{ opacity: .55 }} animate={{ opacity: 1 }}>{number(data.kpis[key])}</motion.strong></article>)}</div>}
    <div className="dashboard-grid"><Panel title="Event volume" note="Normalized events by occurrence time"><TrendChart data={data.trend} keys={['events']} hours={hours}/></Panel><Panel title="Severity distribution" note="Event severity in the selected period"><Distribution values={data.severity}/></Panel></div>
    {!analytics && <Panel title="Recent activity" note="Latest events received by the ingestion service" extra={<Link className="btn secondary" to="/live-events">Live Events</Link>}>{data.activity.length ? <EventRows events={data.activity}/> : <Empty title="Waiting for telemetry" text="Create a source and import a log batch to populate the workspace."><Link className="btn secondary" to="/sources">View log sources</Link></Empty>}</Panel>}
    <div className="dashboard-grid equal"><Panel title="Authentication outcomes"><TrendChart data={data.trend} keys={['success','failure']} hours={hours}/></Panel><Panel title="Detection activity"><TrendChart data={data.trend} keys={['detections']} hours={hours}/></Panel><Panel title="Event sources"><Distribution values={data.sources}/></Panel><Panel title="Top source IPs"><Distribution values={data.ips}/></Panel><Panel title="Alert categories"><Distribution values={data.alert_categories}/></Panel><Panel title="Incident status"><Distribution values={data.incident_status}/></Panel></div></>}
  </>
}
