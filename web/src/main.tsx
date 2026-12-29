import './base.css'
import { Component, lazy, Suspense, useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import * as Tooltip from '@radix-ui/react-tooltip'
import { QueryClientProvider } from '@tanstack/react-query'
import { Toaster, toast } from 'sonner'
import { APIError, api, configureSession, post, queries, registerProofPrompt, serverNow } from './api'
import { AuthFrame, Login, PasswordForm, VerifyIdentity } from './auth'
import { Actions, Button, ConfirmProvider, ErrorState, Loading, Modal } from './ui'
import { dateTime, remember, setting, title } from './format'
import type { Session } from './model'
import { Enrollment } from './admin/Enrollment'
import { Recovery } from './admin/Recovery'

const Console=lazy(()=>import('./Console').then(module=>({default:module.Console})))

class Boundary extends Component<{ children: ReactNode }, {failed:boolean}> {
  state = { failed: false }
  static getDerivedStateFromError() { return {failed:true} }
  render() {
    if (this.state.failed) return <ErrorState error={new Error('页面遇到错误，请刷新后重试')} retry={()=>location.reload()}/>
    return this.props.children
  }
}

function Portal() {
  const [light,setLight] = useState(() => setting('theme','dark') === 'light')
  const [session,setSession] = useState<Session | null>(null)
  const [loaded,setLoaded] = useState(false)
  const [error,setError] = useState<unknown>(null)
  const [codes,setCodes]=useState<string[]>([])
  const [expired,setExpired] = useState(false)
  const [proof,setProof] = useState(false)
  const [idle,setIdle] = useState(false)
  const proofWaiters = useRef<((result:boolean)=>void)[]>([])
  const current = useRef<Session | null>(null)
  const deadline=useRef(0)
  const tabs=useRef<BroadcastChannel|null>(null)

  useEffect(() => {
    document.documentElement.dataset.theme = light ? 'light' : 'dark'
    document.querySelector('meta[name=theme-color]')?.setAttribute('content',light ? '#f5f7fb' : '#0c0e15')
    remember('theme',light ? 'light' : 'dark')
  }, [light])
  const toggle = () => setLight(v => !v)

  const accept = useCallback((s: Session) => {
    if(current.current?.id===s.id&&Date.parse(s.serverTime)<Date.parse(current.current.serverTime))return
    deadline.current=Date.now()+Math.max(0,Date.parse(s.expires)-(Date.parse(s.serverTime)||Date.now()))
    configureSession(s)
    current.current = s
    setSession(s)
    setExpired(false)
    setIdle(deadline.current-Date.now()<90_000&&Date.parse(s.expires)<Date.parse(s.hardLimit))
    setLoaded(true)
    setError(null)
  }, [])
  const finishProof = useCallback((v:boolean) => {
    setProof(false)
    for (const done of proofWaiters.current.splice(0)) done(v)
  }, [])
  const clear = useCallback((timedOut = false) => {
    if(!timedOut && current.current)tabs.current?.postMessage({kind:'close',id:current.current.id})
    current.current = null
    configureSession(null)
    finishProof(false)
    setSession(null)
    setIdle(false)
    setExpired(timedOut)
    toast.dismiss()
    queries.clear()
    title('登录')
  }, [finishProof])
  useEffect(() => {
    if('BroadcastChannel' in window){
      const channel=new BroadcastChannel('portal-session-v1')
      tabs.current=channel
      channel.onmessage=({data})=>{
        const active=current.current?.id
        if(!data||typeof data.id!=='string')return
        if(active&&(data.kind==='close'&&data.id===active||data.kind==='login'&&data.id!==active))clear(true)
      }
    }
    function restore(e:PageTransitionEvent){
      if(e.persisted)location.reload()
    }
    function suspend(e:PageTransitionEvent){
      if(e.persisted)document.documentElement.style.visibility='hidden'
    }
    window.addEventListener('pageshow',restore)
    window.addEventListener('pagehide',suspend)
    registerProofPrompt(() => new Promise(resolve => {
      if (!current.current) { resolve(false); return }
      proofWaiters.current.push(resolve)
      setProof(true)
    }))
    const expired = () => clear(true)
    document.addEventListener('portal:expired',expired)
    return () => {
      window.removeEventListener('pageshow',restore)
      window.removeEventListener('pagehide',suspend)
      tabs.current?.close()
      tabs.current=null
      registerProofPrompt(null)
      document.removeEventListener('portal:expired',expired)
    }
  }, [clear])
  const load = useCallback(async () => {
    setError(null)
    setLoaded(false)
    try { accept(await api<Session>('session',{quiet:true})) }
    catch (err) {
      if (!(err instanceof APIError && err.code === 'expired')) setError(err)
      setLoaded(true)
    }
  }, [accept])
  useEffect(() => { void load() },[load])
  const logout = useCallback(async () => {
    let failed=false
    try { await post('logout') }
    catch (err) { failed=!(err instanceof APIError && err.code === 'expired') }
    clear()
    if(failed)toast.error('网络异常，无法确认服务端已注销。请在恢复连接后重新退出。')
  }, [clear])

  const hardLimit=session?.hardLimit
  const accessEnds=session?.profile.expiresAt
  useEffect(()=>{
    if(!hardLimit)return
    const limit=Date.parse(hardLimit)
    const remaining=limit-serverNow()
    const access=accessEnds&&Date.parse(accessEnds)===limit
    const warn=setTimeout(()=>{
      toast.warning(access?'临时访问即将到期':'即将达到最长登录时限',{
        id:'hard-limit',duration:Math.max(1,limit-serverNow()),
        description:dateTime(hardLimit,true)+' 将自动退出并断开 SSH，请及时保存工作。'+(access?'延期请联系管理员。':''),
      })
    },Math.max(0,remaining-90_000))
    const end=setTimeout(()=>clear(true),Math.max(0,remaining))
    return ()=>{clearTimeout(warn);clearTimeout(end)}
  },[hardLimit,accessEnds,clear])
  const touch = useCallback(async () => {
    const id = current.current?.id
    if (!id) return
    const next = await post<Session>('session/touch')
    if (current.current?.id === id && next.id === id) accept(next)
  }, [accept])
  useEffect(() => {
    if (!session) return
    let active = false
    let lastPing = Date.now()
    let lastCheck=0
    const mark = (e:Event) => {
      // Only a browser-originated interaction counts. An SSH program can
      // trigger ANSI replies from xterm, but those aren't user activity.
      if(e.isTrusted&&!document.hidden)active=true
    }
    const events = ['keydown','pointerdown','wheel','touchstart','input','paste']
    events.forEach(event => document.addEventListener(event,mark,{passive:true,capture:true}))
    async function check() {
      const me = current.current
      if (!me) return
      const now = Date.now()
      const left = deadline.current - now
      if (left <= 0) { clear(true); return }
      if (active && !document.hidden && (now-lastPing > 40_000||left<90_000&&now-lastPing>5000)&&Date.parse(me.expires)<Date.parse(me.hardLimit)) {
        active = false
        lastPing = now
        try { await touch() } catch { /* The expiry event handles rejected sessions. */ }
      } else {
        const near=left<90_000&&Date.parse(me.expires)<Date.parse(me.hardLimit)
        setIdle(near)
        // Another tab can be active. Read the server's deadline without
        // prolonging an otherwise idle session.
        if(near&&now-lastCheck>20_000){lastCheck=now;refreshSession()}
      }
    }
    const timer = setInterval(check,5000)
    function refreshSession(){
      if (!current.current) return
      const id = current.current.id
      api<Session>('session').then(s => {
        if (current.current?.id!==id) return
        if (s.id !== id) { clear(true); return }
        accept(s)
      }).catch(()=>{})
    }
    const onVisible=()=>{if(!document.hidden)refreshSession()}
    document.addEventListener('visibilitychange',onVisible)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange',onVisible)
      events.forEach(event => document.removeEventListener(event,mark,true))
    }
  }, [session?.id, accept, clear, touch])

  const showRecovery=(values:string[])=>{clear();setCodes(values)}
  const mustEnroll=session?.profile.mfaRequired&&!session.profile.mfa
  return <><ConfirmProvider key={session?.id??'signed-out'}>
    {session && !session.profile.mustChange && !mustEnroll ?
      <Suspense fallback={<Loading label="正在打开工作空间"/>}><Console key={session.id} session={session} light={light} toggle={toggle} logout={logout} signedOut={clear} showRecovery={showRecovery}/></Suspense> :
      <AuthFrame light={light} toggle={toggle}>
        {codes.length?<Recovery codes={codes} done={()=>setCodes([])}/>:!loaded ? <Loading label="正在连接 Portal"/> : error ? <ErrorState error={error} retry={load}/> :
          session?.profile.mustChange ? <>
            <div className="auth-title"><h1>设置新密码</h1><p>首次登录，请先为 {session.user} 设置个人密码。</p></div>
            <PasswordForm first onClose={logout} onDone={() => { clear(); toast.success('密码已修改，请重新登录') }}/>
          </> : session ? <Enrollment account={session.user} close={logout} showRecovery={showRecovery}/> : <Login onLogin={s=>{accept(s);tabs.current?.postMessage({kind:'login',id:s.id})}} expired={expired}/>
        }
      </AuthFrame>}
    {proof && session && <VerifyIdentity account={session} onClose={() => finishProof(false)} onVerified={s => { accept(s); finishProof(true) }}/>}
    {idle && session && !proof && <Modal title="会话即将过期" onClose={() => setIdle(false)}>
      <p>即将退出平台，正在运行的 SSH 会话也会断开。</p>
      <Actions>
        <Button onClick={logout}>退出登录</Button>
        <Button variant="primary" onClick={()=>touch().catch(() => toast.error('无法延长会话'))}>保持登录</Button>
      </Actions>
    </Modal>}
  </ConfirmProvider>
    <Toaster theme={light ? 'light' : 'dark'} position="top-center" duration={3200} visibleToasts={3}/>
  </>
}

createRoot(document.getElementById('root')!).render(
  <Boundary><QueryClientProvider client={queries}>
    <Tooltip.Provider delayDuration={430} skipDelayDuration={160}>
      <Portal/>
    </Tooltip.Provider>
  </QueryClientProvider></Boundary>,
)
