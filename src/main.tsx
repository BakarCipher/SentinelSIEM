import { StrictMode, lazy, Suspense, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider, useQueryClient } from '@tanstack/react-query'
import { BrowserRouter, Link, Navigate, NavLink, Outlet, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import * as Dropdown from '@radix-ui/react-dropdown-menu'
import * as Dialog from '@radix-ui/react-dialog'
import { Activity, Bell, ChevronDown, CircleAlert, Database, FileChartColumn, Fingerprint, Gauge, History, Layers, ListFilter, LogOut, Menu, Radio, ScanLine, Search, Settings as Gear, ShieldCheck, SlidersHorizontal, Users as People, X } from 'lucide-react'
import { AnimatePresence, motion, MotionConfig } from 'motion/react'
import { api, authKey, errorText, queryString, ranks, type Page, type Session, type WorkItem } from './api'
import { Badge, Brand, Empty, Feedback, formValues, Loading, useAction, useData, useSession } from './ui'
import Account, { Settings } from './account'
import { Logs, EventDetail, Sources } from './telemetry'
import { Workflow, WorkflowDetail } from './workflow'
import { Detections, Intelligence, Reports } from './tools'
import { AuditLog, Health, Users } from './admin'
import './style.css'

const Landing = lazy(() => import('./landing'))
const Dashboard = lazy(() => import('./dashboard'))
const query = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 10000 } } })
const sections = [
  ['Operations', [
    ['/dashboard','SOC Overview',Gauge,0], ['/live-events','Live Events',Activity,0], ['/sources','Log Sources',Database,0],
    ['/logs','Log Explorer',Search,0], ['/detections','Detection Rules',ScanLine,0], ['/alerts','Security Alerts',Bell,0],
    ['/incidents','Incident Center',CircleAlert,0],
  ]],
  ['Intelligence', [
    ['/threat-intelligence','Threat Intelligence',Fingerprint,0], ['/analytics','Analytics',Layers,0],
    ['/reports','Reports',FileChartColumn,0], ['/event-history','Event History',History,0], ['/settings/profile','Settings',Gear,0],
  ]],
  ['Administration', [
    ['/admin','User Management',People,3], ['/admin/staff','Staff Management',ShieldCheck,2],
    ['/admin/health','System Health',Radio,3], ['/admin/audit','Audit Logs',ListFilter,3],
  ]],
] as const

function Navigation({ session }: { session: Session }) {
  return <nav className="side-links" aria-label="Workspace navigation">{sections.map(([heading, links]) => {
    const allowed = links.filter(([, , , rank]) => ranks[session.user.role] >= rank)
    return allowed.length > 0 && <div key={heading}><div className="nav-label">{heading}</div>{allowed.map(([path,label,Icon]) => <NavLink end={path === '/admin'} to={path} key={path}><Icon size={17}/><span>{label}</span></NavLink>)}</div>
  })}</nav>
}
function useLive(enabled: boolean) {
  const client = useQueryClient()
  const [state, setState] = useState('Connecting')
  const [lastAlert, setLastAlert] = useState<number>()
  const [activeSources, setActiveSources] = useState(0)
  useEffect(() => {
    if (!enabled) return
    let previous: number | undefined
    const stream = new EventSource('/api/live')
    stream.onopen = () => setState('Connected')
    stream.onerror = () => { setState('Reconnecting'); void client.invalidateQueries({ queryKey: authKey }) }
    stream.addEventListener('session-ended', () => {
      stream.close()
      client.removeQueries({ queryKey: ['data'] })
      client.setQueryData(authKey, null)
    })
    stream.addEventListener('telemetry', (event: MessageEvent<string>) => {
      const payload = JSON.parse(event.data) as { alert: number; sources: number }
      if (previous !== undefined && payload.alert > previous) setLastAlert(payload.alert)
      previous = payload.alert
      setActiveSources(payload.sources)
      setState('Connected')
      void client.invalidateQueries({ queryKey: ['data'] })
    })
    const interval = setInterval(() => {
      void client.invalidateQueries({ queryKey: ['data', '/sources'] })
      void client.invalidateQueries({ predicate: ({ queryKey }) => typeof queryKey[1] === 'string' && (queryKey[1].startsWith('/overview') || queryKey[1] === '/admin/health') })
    }, 30000)
    return () => { stream.close(); clearInterval(interval) }
  }, [client, enabled])
  return { state, lastAlert, activeSources, dismiss: () => setLastAlert(undefined) }
}
function Shell({ session }: { session: Session }) {
  const nav = useNavigate()
  const location = useLocation()
  const cache = useQueryClient()
  const action = useAction()
  const [mobile, setMobile] = useState(false)
  const [notifications, setNotifications] = useState(false)
  const [profile, setProfile] = useState(false)
  const [theme, setTheme] = useState(() => localStorage.getItem('sentinel-theme') === 'light' ? 'light' : 'dark')
  const live = useLive(!session.user.must_change)
  const alerts = useData<Page<WorkItem>>('/alerts?page=1', notifications && !session.user.must_change)
  const user = session.user
  useEffect(() => { setMobile(false); setNotifications(false); setProfile(false) }, [location.key])
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('sentinel-theme', theme)
    return () => { delete document.documentElement.dataset.theme }
  }, [theme])
  async function signout() {
    const response = await action.run(() => api('/auth/logout', { method: 'POST', csrf: session.csrf }), '', false)
    if (response) { cache.removeQueries({ queryKey: ['data'] }); cache.setQueryData(authKey, null); nav('/login') }
  }
  return <div className="shell"><a href="#main-content" className="skip">Skip to content</a><aside className="sidebar"><Brand/>{!user.must_change && <Navigation session={session}/>}<div className="sidebar-foot"><span className="tile-icon"><ShieldCheck size={17}/></span><span><strong>BakarCipher</strong><small>Security operations</small></span></div></aside>
    <div className="shell-body"><header className="topbar">
      <Dialog.Root open={mobile} onOpenChange={setMobile}><Dialog.Trigger className="icon-btn mobile-toggle" aria-label="Open navigation"><Menu size={20}/></Dialog.Trigger><Dialog.Portal><Dialog.Overlay className="overlay"/><Dialog.Content asChild><motion.div className="mobile-nav" initial={{ x: -24, opacity: 0 }} animate={{ x: 0, opacity: 1 }}><Dialog.Title className="sr-only">Workspace navigation</Dialog.Title><Dialog.Description className="sr-only">Choose a SentinelSIEM screen.</Dialog.Description><div className="mobile-head"><Brand/><Dialog.Close className="icon-btn" aria-label="Close navigation"><X size={20}/></Dialog.Close></div>{!user.must_change && <Navigation session={session}/>}</motion.div></Dialog.Content></Dialog.Portal></Dialog.Root>
      <div className="workspace-name"><small>WORKSPACE</small><strong>Sentinel Operations</strong></div>
      {!user.must_change && <form className="global-search" onSubmit={event => nav('/logs' + queryString({ q: formValues(event).q }))}><Search size={17}/><input aria-label="Global event search" name="q" placeholder="Search events, hosts, IPs…" maxLength={240}/></form>}
      <div className="top-actions"><div className="connection" title={live.activeSources + ' active sources'}><Badge tone={live.state === 'Connected' ? 'green' : 'medium'}>{user.must_change ? 'Setup' : live.state}</Badge></div>
      {!user.must_change && <Dropdown.Root open={notifications} onOpenChange={open => { setNotifications(open); if (open) live.dismiss() }}><Dropdown.Trigger className="icon-btn notification-trigger" aria-label="Notifications"><Bell size={19}/>{live.lastAlert && <i/>}</Dropdown.Trigger><Dropdown.Portal><Dropdown.Content className="dropdown notification-menu" align="end" sideOffset={9}><Dropdown.Label>Recent security alerts</Dropdown.Label>{alerts.isPending && <Loading/>}{alerts.error && <Feedback error={errorText(alerts.error)}/>}
        {alerts.data?.items.length ? alerts.data.items.slice(0, 5).map(alert => <Dropdown.Item asChild key={alert.id}><Link to={'/alerts/' + alert.id}><Badge tone={alert.severity}>{alert.severity}</Badge><span>{alert.title}</span></Link></Dropdown.Item>) : alerts.data && <p>No alerts have been generated.</p>}<Dropdown.Separator/><Dropdown.Item asChild><Link to="/alerts">Open alert queue</Link></Dropdown.Item></Dropdown.Content></Dropdown.Portal></Dropdown.Root>}
      <Dropdown.Root open={profile} onOpenChange={setProfile}><Dropdown.Trigger className="profile-trigger" aria-label="Account menu"><span className="avatar">{user.name.trim().charAt(0).toUpperCase()}</span><span className="profile-copy"><strong>{user.name}</strong><small>{user.role.replaceAll('_',' ')}</small></span><ChevronDown size={14}/></Dropdown.Trigger><Dropdown.Portal><Dropdown.Content className="dropdown" align="end" sideOffset={9}><Dropdown.Label>{user.username}</Dropdown.Label><Dropdown.Item asChild><Link to="/settings/profile"><Gear size={16}/> Profile settings</Link></Dropdown.Item><Dropdown.Item asChild><Link to="/settings/security"><ShieldCheck size={16}/> Account security</Link></Dropdown.Item><Dropdown.Item onSelect={() => setTheme(theme === 'light' ? 'dark' : 'light')}><SlidersHorizontal size={16}/> Use {theme === 'light' ? 'dark' : 'light'} theme</Dropdown.Item><Dropdown.Separator/><Dropdown.Item onSelect={signout}><LogOut size={16}/> Sign out</Dropdown.Item></Dropdown.Content></Dropdown.Portal></Dropdown.Root></div>
    </header><main id="main-content" className="main-content"><Feedback error={action.error}/><motion.div key={location.pathname} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: .18 }}><Outlet/></motion.div></main></div>
    <AnimatePresence>{live.lastAlert && <motion.div className="toast" role="status" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 12 }}><Bell size={18}/><Link to={'/alerts/' + live.lastAlert} onClick={live.dismiss}>New security alert available</Link><button className="icon-btn" aria-label="Dismiss alert notification" onClick={live.dismiss}><X size={16}/></button></motion.div>}</AnimatePresence>
  </div>
}
function Application() {
  const session = useSession()
  const location = useLocation()
  if (session.isPending) return <main className="standalone"><Brand/><Loading/></main>
  if (session.error) return <main className="standalone"><Brand/><Feedback error={errorText(session.error)}/><button className="btn primary" onClick={() => session.refetch()}>Retry connection</button></main>
  if (!session.data) return <Navigate to="/login" replace/>
  const active = session.data
  if (active.user.must_change && location.pathname !== '/settings/security') return <Navigate to="/settings/security" replace/>
  const level = ranks[active.user.role]
  const denied = <Empty title="Access restricted" text="Your current role does not have access to this section."><Link className="btn secondary" to="/dashboard">Back to overview</Link></Empty>
  return <Routes><Route element={<Shell session={active}/>}>
    <Route path="dashboard" element={<Dashboard/>}/><Route path="analytics" element={<Dashboard key="analytics" analytics/>}/>
    <Route path="logs" element={<Logs key="logs" session={active}/>}/><Route path="logs/:id" element={<EventDetail/>}/>
    <Route path="live-events" element={<Logs key="live" session={active} mode="live"/>}/>
    <Route path="event-history" element={<Logs key="history" session={active} mode="history"/>}/>
    <Route path="sources" element={<Sources session={active}/>}/><Route path="detections" element={<Detections session={active}/>}/>
    <Route path="alerts" element={<Workflow key="alerts" session={active}/>}/><Route path="alerts/:id" element={<WorkflowDetail key="alert" session={active}/>}/>
    <Route path="incidents" element={<Workflow key="incidents" session={active} incident/>}/><Route path="incidents/:id" element={<WorkflowDetail key="incident" session={active} incident/>}/>
    <Route path="threat-intelligence" element={<Intelligence session={active}/>}/><Route path="reports" element={<Reports session={active}/>}/>
    <Route path="settings" element={<Navigate to="/settings/profile" replace/>}/>
    <Route path="settings/profile" element={<Settings key="profile" session={active}/>}/><Route path="settings/security" element={<Settings key="security" session={active}/>}/>
    <Route path="admin" element={level === 3 ? <Users session={active}/> : level === 2 ? <Navigate to="/admin/staff" replace/> : denied}/>
    <Route path="admin/staff" element={level >= 2 ? <Users key="staff" session={active} staff/> : denied}/>
    <Route path="admin/health" element={level === 3 ? <Health session={active}/> : denied}/>
    <Route path="admin/audit" element={level === 3 ? <AuditLog/> : denied}/>
    <Route path="*" element={<Empty title="Page unavailable"><Link className="btn secondary" to="/dashboard">Back to overview</Link></Empty>}/>
  </Route></Routes>
}
createRoot(document.getElementById('root')!).render(<StrictMode><QueryClientProvider client={query}><MotionConfig reducedMotion="user"><BrowserRouter><Suspense fallback={<Loading/>}><Routes>
  <Route path="/" element={<Landing/>}/>
  {['login','register','forgot-password','reset-password','verify-email'].map(path => <Route key={path} path={path} element={<Account key={path}/>}/>)}
  <Route path="*" element={<Application/>}/>
</Routes></Suspense></BrowserRouter></MotionConfig></QueryClientProvider></StrictMode>)
