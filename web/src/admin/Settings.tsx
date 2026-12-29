import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Fingerprint, KeyRound, Laptop, LockKeyhole, LogOut, Monitor, RefreshCw, ServerCog, ShieldCheck, Smartphone } from 'lucide-react'
import { toast } from 'sonner'
import { api, message, post, remove } from '../api'
import { PasswordForm } from '../auth'
import { LiveTerminals } from './LiveTerminals'
import { clock, dateTime, duration } from '../format'
import { roleNames, type Device } from '../model'
import { Flag, Result } from '../operations/shared'
import { useWorkspace } from '../workspace'
import { Actions, Button, CardHeading, CopyButton, Field, Heading, IconButton, Modal, Notice, SecretInput, Segments, TextInput, useConfirm } from '../ui'

type Enrollment={secret:string;qr:string;expires:string}
function MFA({close}:{close:()=>void}){
  const {me,signedOut,showRecovery}=useWorkspace()
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [pending,setPending]=useState<Enrollment|null>(null)
  const [password,setPassword]=useState('')
  const [code,setCode]=useState('')
  const disable=me.profile.mfa
  async function submit(){
    if(busy)return
    setBusy(true);setError('')
    try{
      if(disable){
        await remove('mfa',{password,code})
        toast.success('两步验证已关闭，请重新登录')
        signedOut()
      }else if(!pending){
        setPending(await post<Enrollment>('mfa/begin',{password}))
        setPassword('')
      }else{
        const {codes}=await post<{codes:string[]}>('mfa/confirm',{code})
        showRecovery(codes)
      }
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title={disable?'关闭两步验证':pending?'绑定验证器':'启用两步验证'} onClose={close} locked={busy}
    description={pending?'用支持 TOTP 的验证器扫描二维码，或手动输入下方密钥。':'更改后本账号的所有登录会话及关联终端会立即断开。'}>
    <form onSubmit={e=>{e.preventDefault();void submit()}}>
      <div className="form-stack">
        {disable&&<Notice tone="warning">关闭后仅凭密码即可访问此账号。所有现有恢复码也会失效。</Notice>}
        {!pending?<Field label="平台密码">
          <SecretInput autoFocus required icon={KeyRound} value={password} autoComplete="current-password" onChange={e=>setPassword(e.target.value)}/>
        </Field>:<>
          <div className="qr-box">
            <img src={pending.qr} alt="TOTP 绑定二维码" width={204} height={204}/>
            <div className="pin-value"><code>{pending.secret}</code><CopyButton label="复制绑定密钥" text={pending.secret}/></div>
            <span className="small muted">请于 {clock(pending.expires)} 前完成验证</span>
          </div>
        </>}
        {(disable||pending)&&<Field label={disable?'动态口令或恢复码':'验证器动态口令'}>
          <TextInput autoFocus={!!pending} autoComplete="one-time-code" icon={Fingerprint} placeholder={disable?'输入口令或一次性恢复码':'输入 6 位动态口令'}
            inputMode={disable?'text':'numeric'} maxLength={disable?64:6} required value={code} onChange={e=>setCode(e.target.value.trim())}/>
        </Field>}
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions>
        <Button onClick={close} disabled={busy}>取消</Button>
        <Button busy={busy} type="submit" variant={disable?'danger':'primary'} disabled={!!pending&&!/^\d{6}$/.test(code)}>{disable?'确认关闭':pending?'验证并启用':'下一步'}</Button>
      </Actions>
    </form>
  </Modal>
}

function Account(){
  const {me,signedOut}=useWorkspace()
  const [panel,setPanel]=useState<'password'|'mfa'|null>(null)
  const close=()=>setPanel(null)
  return <section className="card account-settings">
    <CardHeading title="账号与安全"/>
    <div className="card-body">
      <div className="account-id">
        <span className="avatar">{me.user.slice(0,1).toUpperCase()}</span>
        <div className="grow">
          <h3 className="truncate">{me.user}</h3>
          <p>{roleNames[me.profile.role]} · {me.ip}</p>
        </div>
        <span className="small muted hide-mobile">登录于 {dateTime(me.created)}</span>
      </div>
      <div className="setting-item">
        <KeyRound/><div className="grow"><h3>登录密码</h3><p>修改密码后所有会话将退出</p></div>
        <Button size="sm" onClick={()=>setPanel('password')}>修改密码</Button>
      </div>
      <div className="setting-item">
        <ShieldCheck className={me.profile.mfa?'positive':''}/><div className="grow"><h3>两步验证</h3>
          <p>{me.profile.mfa?'已绑定 TOTP 验证器':'建议启用验证器动态口令'}</p></div>
        <Button size="sm" onClick={()=>setPanel('mfa')} variant={me.profile.mfa?'default':'soft'}>{me.profile.mfa?'关闭两步验证':'启用两步验证'}</Button>
      </div>
    </div>
    {panel==='mfa'&&<MFA close={close}/>}
    {panel==='password'&&<Modal title="修改登录密码" onClose={close}>
      <PasswordForm onClose={close} onDone={()=>{toast.success('密码已修改，请重新登录');signedOut()}}/>
    </Modal>}
  </section>
}

function clientDetails(raw:string){
  const os=/Android/.test(raw)?'Android':/(iPhone|iPad)/.test(raw)?'iOS':raw.includes('Windows')?'Windows':raw.includes('Macintosh')?'macOS':raw.includes('Linux')?'Linux':'其他系统'
  const browser=raw.includes('Edg/')?'Edge':raw.includes('Firefox/')?'Firefox':raw.includes('Chrome/')?'Chrome':raw.includes('Safari/')?'Safari':'其他浏览器'
  return {os,browser,mobile:os==='Android'||os==='iOS'}
}
function Sessions(){
  const {me,logout}=useWorkspace()
  const [scope,setScope]=useState<'mine'|'all'>('mine')
  const [busy,setBusy]=useState('')
  const confirm=useConfirm()
  const query=useQuery({queryKey:['sessions',scope],queryFn:({signal})=>api<Device[]>('sessions?all='+(scope==='all'?'1':'0'),{signal}),gcTime:0})
  async function revoke(d:Device){
    if(d.id===me.id){logout();return}
    if(!await confirm({title:'注销登录会话？',description:<>
      账号 <strong>{d.user}</strong> 在 <code>{d.ip}</code> 上的此会话及关联终端会立即断开。
    </>,confirm:'注销会话',danger:true}))return
    setBusy(d.id)
    try{
      await remove('sessions/'+d.id)
      toast.success('登录会话已注销')
      void query.refetch()
    }catch(err){toast.error(message(err))}finally{setBusy('')}
  }
  return <section className="card">
    <CardHeading title={<>登录会话 <span className="count">{query.data?.length||0}</span></>}>
      {me.profile.role==='admin'&&<Segments label="会话范围" value={scope} onChange={setScope} options={[['mine','我的设备'],['all','所有成员']]}/>}
      <IconButton icon={RefreshCw} label="刷新会话" onClick={()=>query.refetch()} busy={query.isFetching}/>
    </CardHeading>
    <Result query={query}>{devices=><div className="table-wrap">
      <table className="data-table">
        <thead><tr><th>客户端</th><th>账号</th><th>来源 IP</th><th>登录时间</th><th>最近活动</th><th className="align-right">操作</th></tr></thead>
        <tbody>{devices.map(d=>{
          const {os,browser,mobile}=clientDetails(d.client)
          const Icon=mobile?Smartphone:Monitor
          return <tr key={d.id}>
            <td><span className="inline" title={d.client}><Icon/>{browser} · {os} {d.id===me.id&&<Flag tone="success">当前</Flag>}</span></td>
            <td>{d.user}</td><td className="mono">{d.ip}</td><td>{dateTime(d.created)}</td><td>{dateTime(d.lastActive)}</td>
            <td className="align-right"><Button variant="ghost" size="sm" icon={LogOut} busy={busy===d.id} onClick={()=>revoke(d)}>注销</Button></td>
          </tr>
        })}</tbody>
      </table>
    </div>}</Result>
  </section>
}
type SystemInfo={
  version:string;certificate:{fingerprint:string;expires:string;names:string[]};sshNetworks:string[]|null
  eventLimit:number;idleSeconds:number;sessionSeconds:number;sampleSeconds:number;maxConnections:number
}
function System(){
  const query=useQuery({queryKey:['system'],queryFn:({signal})=>api<SystemInfo>('system',{signal})})
  return <Result query={query}>{s=><>
    <section className="card">
      <CardHeading title={<span className="inline"><ServerCog/> 平台运行参数</span>}/>
      <dl className="card-body data-lines">
        <div><dt>Portal 版本</dt><dd className="mono">{s.version}</dd></div>
        <div><dt>采集间隔</dt><dd>{s.sampleSeconds} 秒</dd></div>
        <div><dt>SSH 并发上限</dt><dd>{s.maxConnections} 条连接</dd></div>
        <div><dt>空闲超时 / 最长会话</dt><dd>{duration(s.idleSeconds)} / {duration(s.sessionSeconds)}</dd></div>
        <div><dt>保留审计事件</dt><dd>{s.eventLimit.toLocaleString()} 条</dd></div>
        <div><dt>SSH 允许网段</dt><dd>{s.sshNetworks?.join('、')||'默认策略，未配置网段白名单'}</dd></div>
      </dl>
    </section>
    <section className="card cert-settings">
      <CardHeading title={<span className="inline"><LockKeyhole/> 自签名 HTTPS 证书</span>}><Flag tone="info">TLS 1.3 · 11888</Flag></CardHeading>
      <div className="card-body">
        <dl className="data-lines">
          <div><dt>有效期至</dt><dd>{dateTime(s.certificate.expires,true)}</dd></div>
          <div><dt>覆盖地址</dt><dd className="mono">{s.certificate.names.join(' · ')}</dd></div>
          <div><dt>SHA-256 指纹</dt><dd className="mono"><span>{s.certificate.fingerprint}</span><CopyButton text={s.certificate.fingerprint}/></dd></div>
        </dl>
        <p>首次访问或换证时，请在平台主机运行 <code>portal cert</code>，用独立渠道核对浏览器展示的证书指纹。</p>
      </div>
    </section>
  </>}</Result>
}
export default function Settings(){
  const {me,logout}=useWorkspace()
  return <>
    <Heading title="平台设置" note="账号安全、登录会话与运行信息"><Button icon={LogOut} onClick={logout}>退出登录</Button></Heading>
    <div className="stack">
      <div className="grid-two">
        <Account/>
        {me.profile.role==='admin'?<System/>:<section className="card">
          <CardHeading title={<span className="inline"><Laptop/> 访问权限</span>}/>
          <dl className="card-body data-lines">
            <div><dt>平台版本</dt><dd>{me.version}</dd></div>
            <div><dt>角色</dt><dd>{roleNames[me.profile.role]}</dd></div>
            <div><dt>授权范围</dt><dd>{me.profile.allHosts?'全部节点':me.profile.hosts.length+' 个指定节点'}</dd></div>
            <div><dt>会话到期</dt><dd>{dateTime(me.expires,true)}</dd></div>
          </dl>
        </section>}
      </div>
      {me.profile.role!=='viewer'&&<LiveTerminals/>}
      <Sessions/>
    </div>
  </>
}

