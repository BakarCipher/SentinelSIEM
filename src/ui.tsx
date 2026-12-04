import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import * as Dialog from '@radix-ui/react-dialog'
import { Activity, ArrowLeft, ArrowRight, ChevronRight, Database, Shield, X } from 'lucide-react'
import { Link, useLocation } from 'react-router-dom'
import { motion } from 'motion/react'
import { api, ApiError, authKey, errorText, type Session } from './api'

export function useSession() {
  return useQuery({ queryKey: authKey, queryFn: async ({ signal }) => {
    try { return await api<Session>('/auth/me', { signal }) }
    catch (error) { if (error instanceof ApiError && error.status === 401) return null; throw error }
  }, retry: false, staleTime: 30_000 })
}
export function useData<T>(path: string, enabled = true) {
  return useQuery({ queryKey: ['data', path], queryFn: ({ signal }) => api<T>(path, { signal }), enabled })
}
export function useAction() {
  const query = useQueryClient()
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const [notice, setNotice] = useState('')
  async function run<T>(action: () => Promise<T>, success = '', refresh = true) {
    setPending(true); setError(''); setNotice('')
    try {
      const result = await action()
      setNotice(success)
      if (refresh) await query.invalidateQueries({ queryKey: ['data'] })
      return result
    } catch (problem) { setError(errorText(problem)); return undefined }
    finally { setPending(false) }
  }
  return { run, error, pending, notice }
}
export function Brand() {
  return <Link className="brand" to="/" aria-label="BakarCipher home"><span className="brand-mark"><Shield size={22} /><Activity size={12} /></span><span><strong>BakarCipher</strong><small>SENTINELSIEM</small></span></Link>
}
export function Badge({ children, tone = '' }: { children: ReactNode; tone?: string }) {
  return <span className={'badge ' + tone}><span className="badge-dot" />{children}</span>
}
export function Feedback({ error, notice }: { error?: string | null; notice?: string }) {
  return <>{error && <div className="feedback error" role="alert">{error}</div>}{notice && <div className="feedback success" role="status">{notice}</div>}</>
}
export function Loading() { return <div className="skeleton" role="status" aria-label="Loading"><i/><i/><i/></div> }
export function Empty({ title = 'No records to display', text = 'Records will appear here when they are available.', children }: { title?: string; text?: string; children?: ReactNode }) {
  return <div className="empty"><span className="tile-icon"><Database size={21} /></span><strong>{title}</strong><p>{text}</p>{children}</div>
}
export function PageTitle({ title, detail, children }: { title: string; detail: string; children?: ReactNode }) {
  return <div className="page-title"><div><div className="eyebrow"><span/> OPERATIONS WORKSPACE</div><h1>{title}</h1><p>{detail}</p></div>{children && <div className="actions">{children}</div>}</div>
}
export function Panel({ title, note, children, extra, className = '' }: { title: string; note?: string; children: ReactNode; extra?: ReactNode; className?: string }) {
  return <section className={'panel ' + className}><header className="panel-head"><div><h2>{title}</h2>{note && <p>{note}</p>}</div>{extra}</header>{children}</section>
}
export function Table({ labels, children }: { labels: string[]; children: ReactNode }) {
  return <div className="table-wrap" tabIndex={0} role="region" aria-label="Data table"><table><thead><tr>{labels.map(label => <th key={label} scope="col">{label}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
}
export function Pager({ page, total, size = 25, setPage }: { page: number; total: number; size?: number; setPage: (p: number) => void }) {
  return <div className="pager"><span>{total ? (page - 1) * size + 1 : 0}–{Math.min(page * size, total)} of {total}</span><button className="icon-btn" aria-label="Previous page" disabled={page === 1} onClick={() => setPage(page - 1)}><ArrowLeft size={16}/></button><button className="icon-btn" aria-label="Next page" disabled={page * size >= total} onClick={() => setPage(page + 1)}><ArrowRight size={16}/></button></div>
}
export function Modal({ title, description, trigger, children }: { title: string; description: string; trigger: ReactNode; children: (close: () => void) => ReactNode }) {
  const [open, setOpen] = useState(false)
  const location = useLocation()
  useEffect(() => { setOpen(false) }, [location.key])
  return <Dialog.Root open={open} onOpenChange={setOpen}><Dialog.Trigger asChild>{trigger}</Dialog.Trigger><Dialog.Portal><Dialog.Overlay className="overlay"/><Dialog.Content className="modal" asChild><motion.div initial={{ opacity: 0, scale: .98 }} animate={{ opacity: 1, scale: 1 }}><Dialog.Close className="icon-btn modal-close" aria-label="Close dialog"><X size={18}/></Dialog.Close><Dialog.Title>{title}</Dialog.Title><Dialog.Description>{description}</Dialog.Description>{children(() => setOpen(false))}</motion.div></Dialog.Content></Dialog.Portal></Dialog.Root>
}
export function Field({ label, children }: { label: string; children: ReactNode }) { return <label className="field"><span>{label}</span>{children}</label> }
export function Select({ name, label, items, value, onChange, blank, disabled }: { name?: string; label: string; items: readonly (string | { value: string | number; label: string })[]; value?: string; onChange?: (value: string) => void; blank?: string; disabled?: boolean }) {
  return <Field label={label}><select name={name} value={onChange ? value : undefined} defaultValue={onChange ? undefined : value} onChange={onChange ? e => onChange(e.target.value) : undefined} disabled={disabled}>{blank && <option value="">{blank}</option>}{items.map(item => typeof item === 'string' ? <option key={item} value={item}>{item}</option> : <option key={item.value} value={item.value}>{item.label}</option>)}</select></Field>
}
export function SearchForm({ initial = '', onSearch, label = 'Search' }: { initial?: string; onSearch: (text: string) => void; label?: string }) {
  return <form className="search-form" onSubmit={e => onSearch(formValues(e).q)}><input aria-label={label} name="q" defaultValue={initial} placeholder={label} maxLength={160}/><button className="btn secondary">Search</button></form>
}
export function formValues(event: FormEvent<HTMLFormElement>) {
  event.preventDefault()
  return Object.fromEntries([...new FormData(event.currentTarget)].map(([key, value]) => [key, String(value)]))
}
export function DetailLink({ to, children }: { to: string; children: ReactNode }) {
  return <Link className="detail-link" to={to}>{children}<ChevronRight size={15}/></Link>
}
