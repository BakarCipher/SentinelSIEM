import { useState, type FormEvent } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { useQueryClient } from '@tanstack/react-query'
import { ArrowRight, LockKeyhole } from 'lucide-react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { api, authKey, type Session, type User } from './api'
import { Brand, Feedback, Field, formValues, Modal, PageTitle, Panel, useAction } from './ui'

const schema = z.object({
  name: z.string().trim().min(1, 'Enter your full name.').max(120),
  username: z.string().regex(/^[a-zA-Z0-9_.-]{3,40}$/, 'Use 3–40 letters, digits, dots, dashes or underscores.'),
  email: z.email('Enter a valid email address.'),
  password: z.string().min(12, 'Use at least 12 characters.').max(128),
  confirm: z.string(),
  terms: z.boolean().refine(Boolean, 'Accept the terms to continue.'),
}).refine(data => data.password === data.confirm, { path: ['confirm'], message: 'Passwords must match.' })

export default function Account() {
  const { pathname, hash } = useLocation()
  const mode = pathname.slice(1)
  const token = new URLSearchParams(hash.slice(1)).get('token') ?? ''
  const nav = useNavigate()
  const cache = useQueryClient()
  const action = useAction()
  const [mismatch, setMismatch] = useState('')
  const { register, handleSubmit, formState: { errors } } = useForm<z.infer<typeof schema>>({ resolver: zodResolver(schema), defaultValues: { terms: false } })
  const isRegister = mode === 'register'
  const titles: Record<string, string> = { login: 'Sign in to SentinelSIEM', register: 'Create your account', 'forgot-password': 'Recover your account', 'reset-password': 'Set a new password', 'verify-email': 'Verify your email' }
  const descriptions: Record<string, string> = { login: 'Access the BakarCipher security operations workspace.', register: 'Start with read-only access to the SOC workspace.', 'forgot-password': 'Enter your email to request an account link.', 'reset-password': 'Use the link you received to set a new password.', 'verify-email': 'Confirm your email address to activate your account.' }
  async function submit(event: FormEvent<HTMLFormElement>) {
    const fields = formValues(event)
    setMismatch('')
    if (mode === 'reset-password' && fields.password !== fields.confirm) { setMismatch('Passwords must match.'); return }
    if (mode === 'login') {
      const session = await action.run(() => api<Session>('/auth/login', { method: 'POST', body: fields }), '', false)
      if (session) { cache.removeQueries({ queryKey: ['data'] }); cache.setQueryData(authKey, session); nav(session.user.must_change ? '/settings/security' : '/dashboard') }
      return
    }
    const [path, body] = mode === 'verify-email' ? ['verify', { token }] : mode === 'reset-password'
      ? ['reset', { token, password: fields.password }] : ['forgot', fields]
    await action.run(() => api('/auth/' + path, { method: 'POST', body }),
      path === 'verify' ? 'Email verified. Sign in to continue.' : path === 'reset' ? 'Password updated. Sign in to continue.' : 'If the address is eligible, a link will be sent.', false)
  }
  return <main className="account-screen"><div className="account-nav"><Brand/><Link className="btn ghost" to="/">Back to platform</Link></div><div className="account-card"><span className="tile-icon"><LockKeyhole size={24}/></span><div className="eyebrow"><span/> SECURE ACCESS</div><h1>{titles[mode]}</h1><p>{descriptions[mode]}</p>
    <Feedback error={action.error || mismatch || ((mode === 'verify-email' || mode === 'reset-password') && !token ? 'Open the one-time link from your email.' : '')} notice={action.notice}/>
    {isRegister ? <><form className="form-stack" onSubmit={handleSubmit(data => action.run(() => api('/auth/register', { method: 'POST', body: data }), 'Check your email for a verification link.', false))}>
      {([['name','Full name','text','name'],['username','Username','text','username'],['email','Email','email','email'],['password','Password','password','new-password'],['confirm','Confirm password','password','new-password']] as const).map(([key,label,type,auto]) => <Field key={key} label={label}><input {...register(key)} type={type} autoComplete={auto} aria-invalid={!!errors[key]}/>{errors[key] && <small className="field-error">{errors[key]?.message}</small>}</Field>)}
      <label className="check"><input type="checkbox" {...register('terms')}/> I accept the workspace terms.</label>{errors.terms && <small className="field-error">{errors.terms.message}</small>}
      <button className="btn primary" disabled={action.pending}>Create Account <ArrowRight size={16}/></button>
    </form><Modal title="Workspace terms" description="Read the terms for using this installation." trigger={<button type="button" className="text-button">Read workspace terms</button>}>{() => <p>Use this workspace only for security monitoring you are authorized to perform. Import only data you have permission to process. Workspace administrators can review account activity and configure retention.</p>}</Modal></> :
    <form className="form-stack" onSubmit={submit}>
      {mode === 'login' && <><Field label="Username or email"><input name="login" autoComplete="username" maxLength={254} required/></Field><Field label="Password"><input name="password" type="password" autoComplete="current-password" maxLength={128} required/></Field></>}
      {mode === 'forgot-password' && <Field label="Email"><input name="email" type="email" autoComplete="email" required/></Field>}
      {mode === 'reset-password' && <><Field label="New password"><input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={128} required/></Field><Field label="Confirm password"><input name="confirm" type="password" autoComplete="new-password" required/></Field></>}
      <button className="btn primary" disabled={action.pending || (!token && (mode === 'verify-email' || mode === 'reset-password'))}>{mode === 'login' ? 'Sign In' : mode === 'verify-email' ? 'Verify Email' : mode === 'reset-password' ? 'Update Password' : 'Send Account Link'} <ArrowRight size={16}/></button>
    </form>}
    <div className="account-links">{mode === 'login' ? <><Link to="/forgot-password">Forgot password?</Link><Link to="/register">Create an account</Link></> : <Link to="/login">Back to sign in</Link>}</div>
  </div></main>
}

export function Settings({ session }: { session: Session }) {
  const action = useAction()
  const cache = useQueryClient()
  const navigate = useNavigate()
  const security = useLocation().pathname.endsWith('/security')
  const user = session.user
  async function save(event: FormEvent<HTMLFormElement>) {
    const fields = formValues(event)
    if (security) {
      if (fields.password !== fields.confirm) {
        await action.run(async () => { throw new Error('Passwords must match.') }, '', false)
        return
      }
      const updated = await action.run(() => api<Session>('/auth/password', { method: 'POST', body: fields, csrf: session.csrf }), 'Password updated. Other sessions were revoked.', false)
      if (updated) cache.setQueryData(authKey, updated)
    } else {
      const updated = await action.run(() => api<User>('/auth/profile', { method: 'PATCH', body: fields, csrf: session.csrf }), 'Profile saved.', false)
      if (updated) cache.setQueryData(authKey, { ...session, user: updated })
    }
  }
  async function revoke() {
    const result = await action.run(() => api('/auth/revoke', { method: 'POST', csrf: session.csrf }), '', false)
    if (result) { cache.removeQueries({ queryKey: ['data'] }); cache.setQueryData(authKey, null); navigate('/login') }
  }
  return <><PageTitle title="Settings" detail="Manage your SentinelSIEM account and sessions."/><div className="tabs"><Link to="/settings/profile">Profile</Link><Link to="/settings/security">Security</Link></div><Panel title={security ? 'Change password' : 'Your profile'} note={user.must_change ? 'Replace your temporary password to unlock the workspace.' : undefined} className="form-panel"><Feedback error={action.error} notice={action.notice}/><form className="form-stack" onSubmit={save}>
  {security ? <><Field label="Current password"><input type="password" name="current" required maxLength={128} autoComplete="current-password"/></Field><Field label="New password"><input type="password" name="password" required minLength={12} maxLength={128} autoComplete="new-password"/></Field><Field label="Confirm new password"><input type="password" name="confirm" required autoComplete="new-password"/></Field></> : <><Field label="Full name"><input name="name" defaultValue={user.name} required maxLength={120}/></Field><Field label="Username"><input value={user.username} readOnly/></Field><Field label="Email"><input value={user.email} readOnly/></Field></>}
  <button className="btn primary" disabled={action.pending}>{security ? 'Update password' : 'Save profile'}</button></form></Panel>{security && <Panel title="Active sessions" note="Revoke all sessions and sign out of this device."><Modal title="Revoke all sessions?" description="You will need to sign in again on each device." trigger={<button className="btn secondary">Revoke sessions</button>}>{() => <button className="btn danger" disabled={action.pending} onClick={revoke}>Revoke all sessions</button>}</Modal></Panel>}</>
}
