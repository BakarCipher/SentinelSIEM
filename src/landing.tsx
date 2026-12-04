import { useState } from 'react'
import { Link } from 'react-router-dom'
import { motion, useReducedMotion } from 'motion/react'
import { Activity, ArrowDown, ArrowRight, ChevronDown, Database, FileChartColumn, Fingerprint, GitBranch, ShieldCheck, Waypoints } from 'lucide-react'
import { Brand } from './ui'

const features = [
  [Database, 'Centralized telemetry', 'Normalize endpoint, syslog and structured event data in a searchable investigation workspace.'],
  [GitBranch, 'Explainable detection', 'Turn signals into alerts with structured conditions, thresholds, correlation windows and linked evidence.'],
  [ShieldCheck, 'Incident management', 'Triage alerts, assign ownership and capture decisions in a chronological incident timeline.'],
  [Fingerprint, 'Threat intelligence', 'Import local indicators and trace exact IP, domain and hash matches back to source events.'],
  [Activity, 'Security analytics', 'See event trends, authentication outcomes and detection activity from the data you collect.'],
  [FileChartColumn, 'Investigation reports', 'Generate BakarCipher-branded PDF reports and export approved datasets.'],
] as const

function SignalMap() {
  const reduce = useReducedMotion()
  const [paused, setPaused] = useState(false)
  const wires = ['M115 65 H156 Q171 65 171 80 V136 Q171 151 186 151 H221','M115 151 H221','M115 238 H156 Q171 238 171 223 V166 Q171 151 186 151 H221','M314 151 H365','M453 151 H476 Q490 151 490 137 V101 Q490 87 504 87 H534','M453 151 H476 Q490 151 490 165 V204 Q490 218 504 218 H534']
  return <div className="signal-card"><div className="signal-top"><span><Waypoints size={16} aria-hidden="true"/> Telemetry pipeline</span><button className="demo-badge" type="button" disabled={!!reduce} onClick={() => setPaused(!paused)}>{reduce ? 'Illustrative demo' : paused ? 'Resume demo' : 'Pause demo'}</button></div>
    <div className="signal-map"><svg viewBox="0 0 650 302" role="img" aria-label="Demo pipeline from Windows, Linux and firewall through ingestion and detection to alerts and SOC dashboard">
      <defs><pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse"><path d="M 24 0 L 0 0 0 24" fill="none" className="signal-grid-line" strokeOpacity=".6"/></pattern></defs>
      <rect width="650" height="302" fill="url(#grid)"/>
      {wires.map((wire, index) => <g key={wire}><path d={wire} fill="none" className="signal-wire" strokeWidth="1.6"/>{!reduce && !paused && <motion.path d={wire} fill="none" className={index === 4 ? 'signal-pulse signal-pulse-accent' : 'signal-pulse'} strokeWidth="2.4" strokeDasharray="6 42" animate={{ strokeDashoffset: [48, 0] }} transition={{ duration: 1.35 + index * .14, repeat: Infinity, ease: 'linear' }}/>}</g>)}
      {[[17,38,'WINDOWS','Endpoint logs'],[17,124,'LINUX','Auth & syslog'],[17,211,'FIREWALL','Network logs'],[220,116,'INGEST','Normalize'],[365,116,'DETECT','Correlate'],[534,59,'ALERTS','Triage'],[534,190,'SOC VIEW','Investigate']].map(([x,y,label,sub], i) => <g key={label} transform={'translate('+x+','+y+')'}><rect width={i > 2 && i < 5 ? 90 : 98} height={i > 2 && i < 5 ? 70 : 54} rx="9" className={i === 4 ? 'signal-node signal-node-accent' : 'signal-node'} fill={i > 2 && i < 5 ? 'var(--raised)' : 'var(--card)'}/><circle cx="12" cy={i > 2 && i < 5 ? 26 : 19} r="3" className={i === 4 || i === 5 ? 'signal-dot signal-dot-accent' : 'signal-dot'}/><text x="21" y={i > 2 && i < 5 ? 30 : 23} className="svg-title">{label}</text><text x="12" y={i > 2 && i < 5 ? 51 : 41} className="svg-caption">{sub}</text></g>)}
    </svg></div><div className="signal-bottom"><span><i/> Collect</span><span><i/> Correlate</span><span><i/> Detect</span><span><i/> Respond</span></div></div>
}

const workflow = [
  ['Collect and normalize', 'Import structured logs or forward telemetry from a configured collector.'],
  ['Apply detection rules', 'Review the matched rule and the stored events that triggered it.'],
  ['Investigate linked evidence', 'Assign the alert and record investigation decisions in a linked incident.'],
  ['Generate a report', 'Export the incident and its evidence for handoff.'],
] as const

const overviewScreenshot = new URL('../docs/overview.png', import.meta.url).href

export default function Landing() {
  return <div className="landing">
    <a href="#landing-main" className="skip">Skip to content</a>
    <header className="landing-nav">
      <Brand/>
      <nav aria-label="Platform"><a href="#platform">Platform</a><a href="#workflow">Workflow</a><a href="#faq">FAQ</a></nav>
      <div className="actions"><Link className="btn ghost" to="/login">Sign In</Link><Link className="btn secondary" to="/register">Create Account <ArrowRight size={15} aria-hidden="true"/></Link></div>
    </header>
    <main id="landing-main" tabIndex={-1}>
      <section className="hero">
        <div className="hero-inner">
          <div className="hero-copy">
            <h1>Trace the alert.<br/>Follow the evidence.</h1>
            <div className="hero-aside"><p className="hero-description">SentinelSIEM connects alerts to source events so you can document investigations and hand off the evidence in an incident report.</p>
            <div className="actions"><Link className="btn primary" to="/dashboard">Launch SentinelSIEM <ArrowRight size={17} aria-hidden="true"/></Link><a className="btn secondary" href="#platform">Explore Platform <ArrowDown size={16} aria-hidden="true"/></a></div></div>
          </div>
          <figure className="product-preview">
            <figcaption><strong>SOC Overview</strong><span>Synthetic telemetry · Select image to enlarge</span></figcaption>
            <a className="preview-image" href={overviewScreenshot} aria-label="Open the full SOC Overview screenshot"><img src={overviewScreenshot} alt="SentinelSIEM SOC Overview showing telemetry counts, severity distribution and recent activity" width="1440" height="1050" fetchPriority="high"/></a>
          </figure>
        </div>
      </section>
      <section className="landing-section platform" id="platform">
        <h2>Platform capabilities</h2>
        <div className="feature-grid">{features.map(([Icon, title, detail]) =>
          <article className="feature" key={title}><Icon size={19} aria-hidden="true"/><h3>{title}</h3><p>{detail}</p></article>
        )}</div>
      </section>
      <section className="landing-section workflow" id="workflow">
        <h2>Investigation workflow</h2>
        <div className="workflow-grid">
          <div>
            <ol className="steps">{workflow.map(([title, detail]) =>
              <li key={title}><strong>{title}</strong><p>{detail}</p></li>
            )}</ol>
            <Link className="btn secondary" to="/dashboard">Open SOC workspace <ArrowRight size={17} aria-hidden="true"/></Link>
          </div>
          <SignalMap/>
        </div>
      </section>
      <section className="landing-section faq" id="faq">
        <h2>Frequently asked questions</h2>
        <div className="faq-list">{[
          ['Which logs can I bring in?', 'Import JSON, CSV or syslog text. Configured collectors can read selected Windows event channels, Linux log files or trusted UDP syslog traffic.'],
          ['Where does dashboard data come from?', 'Dashboard metrics come from stored events and investigation records. The screenshot above uses synthetic telemetry.'],
          ['Can anyone change detection rules?', 'SOC managers and super administrators can manage rules. New public accounts start with viewer access.'],
          ['What does contained mean on an incident?', 'Contained is a status an analyst records in the incident timeline.'],
        ].map(([q, a]) => <details key={q}><summary>{q}<ChevronDown size={18} aria-hidden="true"/></summary><p>{a}</p></details>)}</div>
      </section>
    </main>
    <footer className="landing-footer"><Brand/><span className="landing-credit">Created by <a href="https://www.linkedin.com/in/bakarcipher/">BakarCipher</a></span><Link to="/login">Sign In <ArrowRight size={14} aria-hidden="true"/></Link></footer>
  </div>
}
