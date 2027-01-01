import { useWrite } from './WriteApproval'
import { useState } from 'react'
import { Ban, BrickWall, CircleCheck, FileClock, ListFilter, LockKeyhole, Network, Plus, RefreshCw, Server, Settings2, ShieldCheck, UserRound } from 'lucide-react'
import { toast } from 'sonner'
import { message, needsRefresh } from '../api'
import { useWorkspace } from '../workspace'
import { Actions, Button, CardHeading, Empty, Field, Modal, Notice, SearchBox, Select, TextInput } from '../ui'
import { clock } from '../format'
import { Flag, Result, usePages, useRemote, type Target } from './shared'
import SecurityPlatform from './security/Platform'
import './security.css'

type Policy={permitRootLogin:string;passwordAuthentication:string;pubkeyAuthentication:string;permitEmptyPasswords:string;maxAuthTries:number;x11Forwarding:string;kbdInteractiveAuthentication:string}
type Jail={active:boolean;banned:string[];totalFailed:number;totalBanned:number;banTime:number;maxRetry:number;hasBanTime:boolean;hasMaxRetry:boolean;hasBanList:boolean}
type Listener={protocol:string;address:string}
type Report={ssh:Policy;fail2ban:Jail;peer:string;listeners:Listener[];who:string[];mac:string;hasSS:boolean}
const policies:[keyof Policy,string,string][]=[
  ['permitRootLogin','Root 远程登录','PermitRootLogin'],['passwordAuthentication','密码登录','PasswordAuthentication'],
  ['pubkeyAuthentication','公钥登录','PubkeyAuthentication'],['permitEmptyPasswords','允许空密码','PermitEmptyPasswords'],
  ['kbdInteractiveAuthentication','键盘交互认证','KbdInteractiveAuthentication'],['x11Forwarding','X11 转发','X11Forwarding'],['maxAuthTries','单次连接最大认证次数','MaxAuthTries'],
]
const labels:Record<string,string>={yes:'是',no:'否','prohibit-password':'限非密码方式','without-password':'限非密码方式','forced-commands-only':'仅强制命令'}
const banTimes:[string,string][]=[['600','10 分钟'],['1800','30 分钟'],['3600','1 小时'],['21600','6 小时'],['86400','1 天']]
const retries:[string,string][]=['3','5','8','10'].map(t=>[t,t+' 次'])
type EditMode='bantime'|'maxretry'|'banip'
type Mode=EditMode|'unbanip'
const actions:Record<Mode,string>={bantime:'调整封禁时长',maxretry:'调整失败阈值',banip:'封禁 IP',unbanip:'解除封禁'}

function SSHPolicy({value}:{value:Policy}){
  return <section className="card">
    <CardHeading title={<span className="inline"><LockKeyhole/> SSH 登录策略</span>}/>
    <div className="card-body">
      {!value.permitRootLogin?<Notice>无法读取 SSH 服务全局配置。请检查 sshd 和 SSH 用户权限。</Notice>:<>
        <div className="policy-list">
          {policies.map(([key,label,raw])=>{
            const v=value[key]
            const attention=v==='yes'&&['permitRootLogin','permitEmptyPasswords'].includes(key)
            return <div key={key} className="row">
              <div>{label}<small className="mono">{raw}</small></div>
              <Flag tone={attention?'warning':'neutral'}>{labels[v]||v||'未知'}</Flag>
            </div>
          })}
        </div>
        <p className="ops-caption">读取 sshd -T 的全局值。针对特定用户或来源的 Match 规则可能不同。</p>
      </>}
    </div>
  </section>
}

function JailPanel({node,report,refresh}:Target&{report:Report;refresh:()=>void}){
  const jail=report.fail2ban
  const {me}=useWorkspace()
  const [dialog,setDialog]=useState<EditMode|null>(null)
  const [value,setValue]=useState('')
  const [expected,setExpected]=useState<string>()
  const [busy,setBusy]=useState(false)
  const [filter,setFilter]=useState('')
  const [error,setError]=useState('')
  const write=useWrite()
  const {items,reset,pagination}=usePages(jail.banned.filter(ip=>ip.includes(filter.trim())),8)
  const change=(mode:EditMode)=>{
    if(busy)return
    setDialog(mode)
    setExpected(mode==='bantime'?String(jail.banTime):mode==='maxretry'?String(jail.maxRetry):undefined)
    setValue('')
    setError('')
  }
  async function submit(action:Mode,input:string){
    const value=input.trim()
    const before=action==='bantime'||action==='maxretry'?expected:undefined
    if(busy||!value||value===before)return
    setBusy(true);setError('')
    try{
      if(!await write(node,'security/jail',{action,value,expected:before}))return
      setDialog(null);toast.success(actions[action]+' 成功');refresh()
    }catch(err){
      if(action==='unbanip'||needsRefresh(err)){
        toast.error(message(err),{duration:10_000})
        setDialog(null);refresh()
      }else setError(message(err))
    }finally{setBusy(false)}
  }
  const duration=(v:string)=>banTimes.find(([s])=>s===v)?.[1]||(v==='-1'?'永久':v+' 秒')
  return <section className="card jail-panel">
    <CardHeading title={<span className="inline"><ShieldCheck/> Fail2Ban · sshd</span>}>
      <Flag dot tone={jail.active?'success':'neutral'}>{jail.active?'运行中':'不可用'}</Flag>
    </CardHeading>
    {!jail.active?<Empty icon={ShieldCheck} title="未检测到活动的 sshd 监狱" note="该节点需要启用 Fail2Ban 的 sshd 监狱，并允许当前 SSH 用户读取。"/>:<>
      <div className="card-body">
        <div className="security-numbers">
          <div><b>{jail.totalFailed}</b>累计失败</div>
          <div><b>{jail.totalBanned}</b>累计封禁</div>
          <div><b>{jail.hasBanList?jail.banned.length:'未知'}</b>当前封禁</div>
        </div>
        <div className="jail-params">
          <button disabled={!jail.hasBanTime} onClick={()=>change('bantime')}>封禁时长 <b>{jail.hasBanTime?duration(String(jail.banTime)):'未知'}</b><Settings2/></button>
          <button disabled={!jail.hasMaxRetry} onClick={()=>change('maxretry')}>失败阈值 <b>{jail.hasMaxRetry?jail.maxRetry+' 次':'未知'}</b><Settings2/></button>
        </div>
        <div className="row"><SearchBox placeholder="查找封禁 IP" value={filter} onChange={v=>{setFilter(v);reset()}}/>
          <Button size="sm" icon={Plus} variant="soft" disabled={!jail.hasBanList} onClick={()=>change('banip')}>封禁 IP</Button></div>
        {!jail.hasBanList?<Notice tone="warning">封禁列表不完整，已暂停封禁和解封。</Notice>:items.length?<div className="banned-list">
          {items.map(ip=><div key={ip} className="row"><span className="mono wrap-text">{ip}</span>
            <Button icon={CircleCheck} size="sm" variant="ghost" disabled={busy} onClick={()=>submit('unbanip',ip)}>解封</Button></div>)}
        </div>:<div className="jail-clean"><Ban/>{filter?'未找到此 IP':'目前没有被封禁的 IP'}</div>}
        {pagination}
        <p className="ops-caption">更改在 Fail2Ban 运行时生效。重启后将重新读取节点配置文件。</p>
      </div>
      {dialog&&<Modal title={actions[dialog]} description={node.name+' · Fail2Ban / sshd'} onClose={()=>setDialog(null)} locked={busy}>
        <form onSubmit={e=>{e.preventDefault();void submit(dialog,value)}}>
          <div className="form-stack">
            {expected!==undefined&&<p>当前值 · <strong>{dialog==='bantime'?duration(expected):expected+' 次'}</strong></p>}
            <Field label={dialog==='bantime'?'新的封禁时长':dialog==='maxretry'?'新的连续失败次数':'IP 地址'}>
              {dialog==='bantime'||dialog==='maxretry'?<Select label={actions[dialog]} choices={[[ '', '请选择新值' ],...(dialog==='bantime'?banTimes:retries).filter(([id])=>id!==expected)]} value={value} onChange={setValue}/>:
                <TextInput autoFocus required value={value} placeholder="输入单个 IPv4 或 IPv6 地址" onChange={e=>setValue(e.target.value)}/>}
            </Field>
            {dialog==='banip'&&<Notice tone="warning">不能封禁当前客户端或平台连接来源。请确认备用登录方式可用。</Notice>}
            {error&&<Notice tone="error">{error}</Notice>}
          </div>
          <Actions>
            <Button onClick={()=>setDialog(null)} disabled={busy}>取消</Button>
            <Button type="submit" variant={dialog==='banip'?'danger':'primary'} busy={busy} disabled={!value.trim()||value===expected||dialog==='banip'&&[me.ip,report.peer].includes(value.trim())}>{actions[dialog]}</Button>
          </Actions>
        </form>
      </Modal>}
    </>}
  </section>
}
function Listeners({report}:{report:Report}){
  const [q,setQ]=useState('')
  const {items,pagination,reset}=usePages(report.listeners.filter(l=>(l.protocol+' '+l.address).includes(q.trim().toLowerCase())),8)
  return <section className="card">
    <CardHeading title={<span className="inline"><Network/> 监听端口 <span className="count">{report.hasSS?report.listeners.length:'—'}</span></span>}>
      <SearchBox value={q} onChange={v=>{reset();setQ(v)}} placeholder="搜索协议或端口"/>
    </CardHeading>
    {!report.hasSS?<Notice tone="warning">未找到 ss 或监听列表读取失败。</Notice>:!items.length?<Empty icon={ListFilter} title="无匹配结果"/>:<>
      <div className="table-wrap">
        <table className="data-table"><thead><tr><th>协议</th><th>本地地址</th></tr></thead>
          <tbody>{items.map((l,i)=><tr key={l.address+i}><td>{l.protocol.toUpperCase()}</td><td className="mono">{l.address}</td></tr>)}</tbody>
        </table>
      </div>
      {pagination}
    </>}
  </section>
}
export default function Security({node}:Target){
  return <>
    <SecurityPlatform key={node.revision} node={node}/>
    <section id="security-controls" className="security-controls" tabIndex={-1} aria-label="防护工具">
      {node.state.status==='blocked'?<Notice tone="warning">自动连接已暂停。请在节点概览核实连接状态后再使用防护工具。</Notice>:<SecurityControls node={node} key={node.revision}/>}
    </section>
  </>
}

function SecurityControls({node}:Target){
  const query=useRemote<Report>(node,'security')
  const {go}=useWorkspace()
  return <>
    <header className="row">
      <div><h2>防护工具</h2>
        <p className="muted small wrap-text">{node.name} · {query.dataUpdatedAt?'读取于 '+clock(new Date(query.dataUpdatedAt).toISOString()):'独立读取节点配置'}</p>
      </div>
      <div className="actions">
        <Button icon={FileClock} onClick={()=>go('logs',node,'sshd.service')}>SSHD 日志</Button>
        <Button icon={Network} onClick={()=>go('network',node)}>网络拓扑</Button>
        <Button icon={BrickWall} onClick={()=>go('firewall',node)}>防火墙</Button>
        <Button busy={query.isFetching} icon={RefreshCw} onClick={()=>void query.refetch()}>刷新配置</Button>
      </div>
    </header>
    <Result query={query}>{report=><div className="stack">
      <div className="grid-two">
        <SSHPolicy value={report.ssh}/>
        <JailPanel node={node} report={report} refresh={query.refetch}/>
      </div>
      <div className="grid-two">
        <Listeners report={report}/>
        <div className="stack">
          <section className="card">
            <CardHeading title={<span className="inline"><Server/> 安全环境</span>}/>
            <div className="card-body policy-list">
              <div className="row">SSH 连接来源 <span className="mono wrap-text">{report.peer||'未知'}</span></div>
              <div className="row">强制访问控制 <span>{report.mac||'未检测到'}</span></div>
            </div>
          </section>
          <section className="card">
            <CardHeading title={<span className="inline"><UserRound/> 当前登录用户</span>}/>
            <pre className="raw-block">{report.who.join('\n')||'who 未返回登录记录'}</pre>
          </section>
        </div>
      </div>
    </div>}</Result>
  </>
}

