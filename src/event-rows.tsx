import { eventOrigins, time, type SecurityEvent } from './api'
import { Badge, DetailLink, Table } from './ui'

export function EventRows({ events }: { events: SecurityEvent[] }) {
  return <Table labels={['Time','Source / host','Category','Severity','Event','Investigate']}>{events.map(row => <tr key={row.id}><td className="mono nowrap">{time(row.timestamp)}</td><td><strong>{row.source}</strong><small>{row.hostname || 'Unknown host'} · {eventOrigins[row.origin]}</small></td><td>{row.category}</td><td><Badge tone={row.severity}>{row.severity}</Badge></td><td className="message-cell">{row.message}</td><td><DetailLink to={'/logs/' + row.id}>View</DetailLink></td></tr>)}</Table>
}

