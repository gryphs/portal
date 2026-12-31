import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, Download, Fingerprint, KeyRound, Laptop, LockKeyhole, LogOut, Monitor, RefreshCw, ServerCog, ShieldCheck, Smartphone } from 'lucide-react'
import { toast } from 'sonner'
import { api, message, post, remove } from '../api'
import { PasswordForm } from '../auth'
import { ConnectionCheck } from './ConnectionCheck'
import { LiveTerminals } from './LiveTerminals'
import { Enrollment, FactorFields } from './Enrollment'
import { RenameAccount } from './RenameAccount'
import { dateTime, download, duration } from '../format'
import { roleNames, type Device } from '../model'
import { Flag, Result } from '../operations/shared'
import { useWorkspace } from '../workspace'
import { Actions, Button, CardHeading, CopyButton, Heading, IconButton, Modal, Notice, Segments, useConfirm } from '../ui'

function FactorChange({close,disable}:{close:()=>void;disable:boolean}){
  const {signedOut,showRecovery}=useWorkspace()
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [proof,setProof]=useState({password:'',code:''})
  async function submit(){
    if(busy)return
    setBusy(true);setError('')
    try{
      if(disable){
        await remove('mfa',proof)
        signedOut()
        toast.success('两步验证已关闭，请重新登录')
      }else{
        const {codes}=await post<{codes:string[]}>('mfa/recovery',proof)
        showRecovery(codes)
      }
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title={disable?'关闭两步验证':'重新生成恢复码'} onClose={close} locked={busy}
    description="更改后本账号的所有登录会话及关联终端会立即断开。">
    <form onSubmit={e=>{e.preventDefault();void submit()}}>
      <div className="form-stack">
        <Notice tone="warning">{disable?'关闭后仅凭密码即可访问此账号。所有现有恢复码也会失效。':'原有恢复码将立即失效。新恢复码只显示一次，请安全保存。'}</Notice>
        <FactorFields value={proof} onChange={setProof} allowRecovery={disable}/>
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions>
        <Button onClick={close} disabled={busy}>取消</Button>
        <Button busy={busy} type="submit" variant={disable?'danger':'primary'}>{disable?'确认关闭':'生成新恢复码'}</Button>
      </Actions>
    </form>
  </Modal>
}

function Account(){
  const {me,signedOut,showRecovery}=useWorkspace()
  const factors=useQuery({queryKey:['factors'],queryFn:({signal})=>api<{required:boolean;remaining:number}>('mfa',{signal}),enabled:me.profile.mfa,gcTime:0})
  const mandatory=factors.data?.required??me.profile.mfaRequired
  const [panel,setPanel]=useState<'name'|'password'|'mfa'|'recovery'|null>(null)
  const close=()=>setPanel(null)
  return <section className="card account-settings">
    <CardHeading title="账号与安全"/>
    <div className="card-body">
      <div className="account-id">
        <span className="avatar">{me.user.slice(0,1).toUpperCase()}</span>
        <div className="grow">
          <h3 className="truncate">{me.user}</h3>
          <p>{roleNames[me.profile.role]} · {me.ip}</p>
          <p className="hide-mobile">登录于 {dateTime(me.created)}</p>
        </div>
        <Button size="sm" onClick={()=>setPanel('name')}>修改账号名</Button>
      </div>
      <div className="setting-item">
        <KeyRound/><div className="grow"><h3>登录密码</h3><p>修改密码后所有会话将退出</p></div>
        <Button size="sm" onClick={()=>setPanel('password')}>修改密码</Button>
      </div>
      <div className="setting-item">
        <ShieldCheck className={me.profile.mfa?'positive':''}/><div className="grow"><h3>两步验证</h3>
          <p>{me.profile.mfa?'已绑定 TOTP 验证器':'建议启用验证器动态口令'}</p></div>
        {mandatory?<Flag tone="info">策略要求</Flag>:<Button size="sm" onClick={()=>setPanel('mfa')} variant={me.profile.mfa?'default':'soft'}>{me.profile.mfa?'关闭两步验证':'启用两步验证'}</Button>}
      </div>
      {me.profile.mfa&&<div className="setting-item">
        <Fingerprint/>
        <div className="grow">
          <h3>一次性恢复码</h3>
          <p>{factors.data?'剩余 '+factors.data.remaining+' 个'+(factors.data.remaining<3?'，建议重新生成':''):factors.isError?'无法获取剩余数量':'正在获取剩余数量…'}</p>
        </div>
        <Button size="sm" onClick={()=>setPanel('recovery')}>重新生成</Button>
      </div>}
      <ConnectionCheck/>
    </div>
    {panel==='name'&&<RenameAccount account={me.profile} close={close}/>}
    {panel==='mfa'&&!me.profile.mfa&&<Enrollment close={close} showRecovery={showRecovery}/>}
    {(panel==='mfa'&&me.profile.mfa||panel==='recovery')&&<FactorChange close={close} disable={panel==='mfa'}/>}
    {panel==='password'&&<Modal title="修改登录密码" onClose={close}>
      <PasswordForm onClose={close} onDone={()=>{signedOut();toast.success('密码已修改，请重新登录')}}/>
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
  historyWriteFailed:boolean;version:string;certificate:{fingerprint:string;expires:string;names:string[]};sshNetworks:string[]|null;webNetworks:string[];clientIP:string
  proxyDomains:string[]
  ingress?:{active:number;limit:number;perPeer:number;denied:number;busy:number}
  sshTools:{active:number;perHost:number;inUse:number;idle:number;reused:number;cacheHits:number;coalesced:number;rateLimited:number;busy:number;hostMiB:number;totalMiB:number}
  inventory:boolean;eventLimit:number;idleSeconds:number;sessionSeconds:number;sampleSeconds:number;maxConnections:number
}
function System(){
  const [fetching,setFetching]=useState('')
  async function inventory(doc:'sbom'|'notices'){
    if(fetching)return
    setFetching(doc)
    try{
      const data=await api<Response>('system/'+doc,{stream:true})
      const blob=await data.blob()
      if(!blob.size||blob.size!==Number(data.headers.get('Content-Length')))throw new Error('文件接收不完整')
      download(blob,doc==='sbom'?'portal.cdx.json':'THIRD_PARTY_NOTICES.txt')
    }catch(err){toast.error(message(err))}finally{setFetching('')}
  }
  const query=useQuery({queryKey:['system'],queryFn:({signal})=>api<SystemInfo>('system',{signal})})
  return <Result query={query}>{s=><>
    <section className="card">
      <CardHeading title={<span className="inline"><ServerCog/> 平台运行参数</span>}>
        <IconButton icon={RefreshCw} label="刷新运行参数" busy={query.isFetching} onClick={()=>query.refetch()}/>
      </CardHeading>
      {s.historyWriteFailed&&<Notice tone="warning">历史趋势写入失败，采集器将在下一周期重试。请检查平台磁盘空间和服务日志。</Notice>}
      <dl className="card-body data-lines">
        <div><dt>Portal 版本</dt><dd className="mono">{s.version}</dd></div>
        {s.inventory&&<div><dt>软件清单</dt><dd className="release-files">
          <Button size="sm" icon={Download} disabled={!!fetching} busy={fetching==='sbom'} onClick={()=>inventory('sbom')}>SBOM</Button>
          <Button size="sm" icon={Download} disabled={!!fetching} busy={fetching==='notices'} onClick={()=>inventory('notices')}>第三方许可</Button>
        </dd></div>}
        <div><dt>采集间隔</dt><dd>{s.sampleSeconds} 秒</dd></div>
        <div><dt>空闲超时 / 最长会话</dt><dd>{duration(s.idleSeconds)} / {duration(s.sessionSeconds)}</dd></div>
        <div><dt>保留审计事件</dt><dd>{s.eventLimit.toLocaleString()} 条</dd></div>
        <div><dt>当前访问来源</dt><dd className="mono">{s.clientIP}</dd></div>
        {s.ingress&&<>
          <div><dt>Web 连接</dt><dd>{s.ingress.active} / {s.ingress.limit} · 单 IP 上限 {s.ingress.perPeer}</dd></div>
          <div><dt>启动后拒绝连接</dt><dd>网段限制 {s.ingress.denied.toLocaleString()} · 并发已满 {s.ingress.busy.toLocaleString()}</dd></div>
        </>}
        <div><dt>Web 直连网段</dt><dd>{s.webNetworks?.join('、')||'应用未限制来源，建议配合管理网或 VPN'}</dd></div>
        <div><dt>本机反向代理域名</dt><dd>{s.proxyDomains?.join('、')||'未启用'}</dd></div>
        <div><dt>SSH 允许网段</dt><dd>{s.sshNetworks?.join('、')||'默认策略，未配置网段白名单'}</dd></div>
      </dl>
    </section>
    <section className="card">
      <CardHeading title={<span className="inline"><Activity/> SSH 运行状态</span>}>
        <IconButton icon={RefreshCw} label="刷新 SSH 状态" busy={query.isFetching} onClick={()=>query.refetch()}/>
      </CardHeading>
      <dl className="card-body data-lines">
        <div><dt>并发任务（含终端）</dt><dd>{s.sshTools.active} / {s.maxConnections} · 单节点上限 {s.sshTools.perHost}</dd></div>
        <div><dt>工具连接</dt><dd>使用中 {s.sshTools.inUse} · 空闲 {s.sshTools.idle}</dd></div>
        <div><dt>SFTP 双向限速</dt><dd>单目标 {s.sshTools.hostMiB} MiB/s · 平台 {s.sshTools.totalMiB} MiB/s</dd></div>
        <div><dt>启动后复用连接</dt><dd>{s.sshTools.reused.toLocaleString()} 次</dd></div>
        <div><dt>启动后复用查询</dt><dd>缓存命中 {s.sshTools.cacheHits.toLocaleString()} · 合并 {s.sshTools.coalesced.toLocaleString()}</dd></div>
        <div><dt>启动后拒绝请求</dt><dd>超频 {s.sshTools.rateLimited.toLocaleString()} · 并发已满 {s.sshTools.busy.toLocaleString()}</dd></div>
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
        <p>在平台主机运行 <code>portal cert</code> 核对指纹。直连时浏览器使用此证书。通过域名反向代理时，浏览器使用代理的域名证书，代理使用此证书验证 Portal。</p>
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
            <div><dt>访问期限</dt><dd>{me.profile.expiresAt?dateTime(me.profile.expiresAt,true):'长期有效'}</dd></div>
            <div><dt>会话到期</dt><dd>{dateTime(me.expires,true)}</dd></div>
          </dl>
        </section>}
      </div>
      {me.profile.role!=='viewer'&&<LiveTerminals/>}
      <Sessions/>
    </div>
  </>
}

