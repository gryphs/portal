import { useState, type FormEvent, type ReactNode } from 'react'
import { ArrowLeft, ArrowRight, CircleHelp, Fingerprint, KeyRound, LockKeyhole, Moon, ShieldCheck, Sun, UserRound } from 'lucide-react'
import { APIError, api, message, post } from './api'
import { useLoginWork } from './loginWork'
import { PortalArt } from './PortalArt'
import { Actions, Button, Field, IconButton, Modal, Notice, SecretInput, TextInput } from './ui'
import type { Session } from './model'
import './auth.css'

export function Brand() {
  return <span className="brand"><img src="/portal.svg" alt="" width="32" height="32"/>Portal</span>
}
export function ThemeToggle({ light, toggle }: {light: boolean; toggle: () => void}) {
  return <IconButton icon={light ? Moon : Sun} label={light ? '切换到深色模式' : '切换到浅色模式'} onClick={toggle}/>
}

interface AuthFrameProps {
  light: boolean
  toggle: () => void
  children: ReactNode
}
export function AuthFrame({ light, toggle, children }: AuthFrameProps) {
  const [help, setHelp] = useState(false)
  const direct = location.port === '11888'
  return <main className="auth-page">
    <div className="auth-top">
      <Brand/>
      <div className="actions">
        <ThemeToggle light={light} toggle={toggle}/>
        <IconButton icon={CircleHelp} label="登录帮助" onClick={() => setHelp(true)}/>
      </div>
    </div>
    <div className="auth-stage">
      <div className="auth-poster" aria-hidden="true"><PortalArt/></div>
      <section className="auth-card">{children}</section>
    </div>
    <footer className="auth-footer">
      <span><ShieldCheck/>{direct ? 'TLS 1.3' : '反向代理'} <i/> HTTPS · {location.port || '443'}</span>
      <button type="button" onClick={() => setHelp(true)}>验证证书与账号恢复</button>
    </footer>
    {help && <Modal title="验证证书与账号恢复" onClose={() => setHelp(false)}>
      <div className="form-stack">
        <h3>首次访问</h3>
        {direct
          ? <p>在平台主机运行 <code>portal cert</code>，将显示的 SHA-256 指纹与浏览器证书详情逐字核对。若指纹不一致，请勿输入凭据。</p>
          : <p>请向管理员确认访问域名，并检查浏览器是否信任该域名的 HTTPS 证书。若出现证书警告，请勿输入凭据。<code>portal cert</code> 显示的是代理连接 Portal 时使用的本机证书。</p>}
        <h3>无法登录</h3>
        <p>这里使用 Portal 平台账号。忘记密码时，请联系平台主机管理员。管理员可在停止服务后使用 <code>portal reset-password</code> 恢复访问。</p>
        <p>无法使用验证器时，可在动态口令栏输入绑定时保存的一次性恢复码。</p>
      </div>
      <Actions><Button onClick={() => setHelp(false)}>知道了</Button></Actions>
    </Modal>}
  </main>
}

export function Login({ onLogin, expired }: { onLogin: (s:Session) => void; expired: boolean }) {
  const work = useLoginWork()
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [second, setSecond] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function submit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    setBusy(true)
    setError('')
    try {
      const pow = await work.take()
      onLogin(await post<Session>('login', { name: name.trim(), password, code, pow }, { quiet: true, verify: false }))
    } catch (err) {
      if (err instanceof APIError && err.code === 'mfa_required') setSecond(true)
      else setError(message(err))
    } finally { setBusy(false) }
  }
  return <form onSubmit={submit} className="auth-form" onFocus={e => {
    if (!busy && e.target instanceof HTMLInputElement) work.prepare()
  }}>
    <div className="auth-title">
      <div className="auth-tag"><span/> {second ? 'TWO-FACTOR AUTHENTICATION' : 'LINUX OPERATIONS'}</div>
      <h1>{second ? '两步验证' : '登录 Portal'}</h1>
      <p>{second ? '使用验证器动态口令或一次性恢复码完成登录。' : '使用平台账号进入多节点运维工作台'}</p>
    </div>
    {second ? <Field label="动态口令或恢复码">
      <TextInput readOnly={busy} autoFocus required icon={Fingerprint} placeholder="输入验证码" value={code} autoComplete="one-time-code" onChange={e => setCode(e.target.value.trim())} maxLength={64}/>
    </Field> : <>
      <Field label="账号">
        <TextInput readOnly={busy} icon={UserRound} placeholder="输入平台账号" autoComplete="username" required value={name} onChange={e => setName(e.target.value)} maxLength={40} autoCapitalize="off" spellCheck={false}/>
      </Field>
      <Field label="密码">
        <SecretInput readOnly={busy} icon={LockKeyhole} placeholder="输入密码" autoComplete="current-password" required value={password} onChange={e => setPassword(e.target.value)}/>
      </Field>
    </>}
    {error ? <Notice tone="error">{error}</Notice> : expired && !second && <Notice tone="warning">会话已结束，请重新登录。</Notice>}
    <Button type="submit" busy={busy} size="lg" variant="primary">{second ? '验证并登录' : '登录'}{!busy && <ArrowRight/>}</Button>
    {second && <Button disabled={busy} variant="ghost" icon={ArrowLeft} onClick={() => { setSecond(false); setError(''); setCode('') }}>返回账号登录</Button>}
  </form>
}

export function PasswordForm({ onDone, onClose, first = false }: { onDone: () => void; onClose: () => void; first?: boolean }) {
  const [oldPassword,setOldPassword] = useState('')
  const [newPassword,setNewPassword] = useState('')
  const [repeat,setRepeat] = useState('')
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  async function submit(e: FormEvent) {
    e.preventDefault()
    if (newPassword !== repeat) { setError('两次输入的新密码不一致'); return }
    setBusy(true)
    try {
      await api('password', { method:'PUT', body:{oldPassword,newPassword} })
      onDone()
    } catch (err) { setError(message(err)) } finally { setBusy(false) }
  }
  return <form onSubmit={submit}>
    <div className="form-stack">
      <Field label={first ? '临时密码' : '当前密码'}><SecretInput required value={oldPassword} autoComplete="current-password" onChange={e=>setOldPassword(e.target.value)}/></Field>
      <Field label="新密码" hint="至少 15 个字符。建议使用独特的长口令。"><SecretInput required autoComplete="new-password" minLength={15} value={newPassword} onChange={e=>setNewPassword(e.target.value)}/></Field>
      <Field label="确认新密码"><SecretInput required autoComplete="new-password" minLength={15} value={repeat} onChange={e=>setRepeat(e.target.value)}/></Field>
      {error && <Notice tone="error">{error}</Notice>}
    </div>
    <Actions><Button onClick={onClose}>{first ? '退出登录' : '取消'}</Button><Button type="submit" variant="primary" busy={busy}>修改并重新登录</Button></Actions>
  </form>
}

export function VerifyIdentity({ account, onVerified, onClose }: {account: Session; onVerified:(s:Session)=>void; onClose:()=>void}) {
  const [password,setPassword] = useState('')
  const [code,setCode] = useState('')
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    try { onVerified(await post<Session>('session/verify',{password,code},{verify:false})) }
    catch (err) { setError(message(err)) } finally { setBusy(false) }
  }
  return <Modal title="验证你的身份" description={`正在以 ${account.user} 执行敏感操作。验证通过后，将继续本次操作。`} onClose={onClose} locked={busy}>
    <form onSubmit={submit}>
      <div className="form-stack">
        <Field label="平台密码"><SecretInput required autoFocus autoComplete="current-password" icon={KeyRound} value={password} onChange={e=>setPassword(e.target.value)}/></Field>
        {account.profile.mfa && <Field label="动态口令或恢复码"><TextInput required autoComplete="one-time-code" value={code} onChange={e=>setCode(e.target.value.trim())}/></Field>}
        {error && <Notice tone="error">{error}</Notice>}
      </div>
      <Actions><Button onClick={onClose} disabled={busy}>取消</Button><Button type="submit" variant="primary" busy={busy}>验证并继续</Button></Actions>
    </form>
  </Modal>
}
