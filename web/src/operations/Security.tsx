import { useState } from 'react'
import { Ban, BrickWall, CircleCheck, FileClock, ListFilter, LockKeyhole, Network, Plus, Server, Settings2, ShieldCheck, UserRound } from 'lucide-react'
import { toast } from 'sonner'
import { message, nodePost } from '../api'
import { useWorkspace } from '../workspace'
import { Actions, Button, CardHeading, Empty, Field, Modal, Notice, SearchBox, Select, TextInput, useConfirm } from '../ui'
import { Flag, Result, ToolHeader, usePages, useRemote, type Target } from './shared'
import './security.css'

type Policy={permitRootLogin:string;passwordAuthentication:string;pubkeyAuthentication:string;permitEmptyPasswords:string;maxAuthTries:number;x11Forwarding:string;kbdInteractiveAuthentication:string}
type Jail={active:boolean;banned:string[];totalFailed:number;totalBanned:number;banTime:number;maxRetry:number}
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
type Mode='bantime'|'maxretry'|'banip'|'unbanip'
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
  const [dialog,setDialog]=useState<Mode|null>(null)
  const [value,setValue]=useState('')
  const [busy,setBusy]=useState(false)
  const [filter,setFilter]=useState('')
  const [error,setError]=useState('')
  const confirm=useConfirm()
  const {items,reset,pagination}=usePages(jail.banned.filter(ip=>ip.includes(filter.trim())),8)
  const change=(mode:Mode,ip?:string)=>{
    const current=mode==='bantime'?String(jail.banTime):String(jail.maxRetry)
    const list=mode==='bantime'?banTimes:retries
    setDialog(mode)
    setValue(mode==='banip'||mode==='unbanip'?ip||'':list.find(([v])=>v===current)?.[0]||list[0][0])
    setError('')
  }
  async function submit(){
    if(!dialog||busy||!value.trim()) return
    const v=value.trim()
    if(dialog==='banip'&&!await confirm({title:'确认封禁此来源？',description:<><p>节点 <strong>{node.name}</strong> 会把 <code>{v}</code> 加入 sshd 封禁列表。请确认该 IP 未用于管理连接。</p></>,danger:true,confirm:'封禁 IP'}))return
    setBusy(true);setError('')
    try{
      await nodePost(node,'security/jail',{action:dialog,value:v})
      setDialog(null);toast.success(actions[dialog]+' 成功');refresh()
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  const time=banTimes.find(([s])=>Number(s)===jail.banTime)?.[1]||(jail.banTime===-1?'永久':jail.banTime+' 秒')
  return <section className="card jail-panel">
    <CardHeading title={<span className="inline"><ShieldCheck/> Fail2Ban · sshd</span>}>
      <Flag dot tone={jail.active?'success':'neutral'}>{jail.active?'运行中':'不可用'}</Flag>
    </CardHeading>
    {!jail.active?<Empty icon={ShieldCheck} title="未检测到活动的 sshd 监狱" note="该节点需要启用 Fail2Ban 的 sshd 监狱，并允许当前 SSH 用户读取。"/>:<>
      <div className="card-body">
        <div className="security-numbers">
          <div><b>{jail.totalFailed}</b>累计失败</div>
          <div><b>{jail.totalBanned}</b>累计封禁</div>
          <div><b>{jail.banned.length}</b>当前封禁</div>
        </div>
        <div className="jail-params">
          <button onClick={()=>change('bantime')}>封禁时长 <b>{time}</b><Settings2/></button>
          <button onClick={()=>change('maxretry')}>失败阈值 <b>{jail.maxRetry} 次</b><Settings2/></button>
        </div>
        <div className="row"><SearchBox placeholder="查找封禁 IP" value={filter} onChange={v=>{setFilter(v);reset()}}/>
          <Button size="sm" icon={Plus} variant="soft" onClick={()=>change('banip')}>封禁 IP</Button></div>
        {items.length?<div className="banned-list">
          {items.map(ip=><div key={ip} className="row"><span className="mono wrap-text">{ip}</span>
            <Button icon={CircleCheck} size="sm" variant="ghost" onClick={()=>change('unbanip',ip)}>解封</Button></div>)}
        </div>:<div className="jail-clean"><Ban/>{filter?'未找到此 IP':'目前没有被封禁的 IP'}</div>}
        {pagination}
        <p className="ops-caption">更改在 Fail2Ban 运行时生效。重启后将重新读取节点配置文件。</p>
      </div>
      {dialog&&<Modal title={actions[dialog]} description={node.name+' · Fail2Ban / sshd'} onClose={()=>setDialog(null)} locked={busy}>
        <form onSubmit={e=>{e.preventDefault();void submit()}}>
          <div className="form-stack">
            <Field label={dialog==='bantime'?'封禁时长':dialog==='maxretry'?'连续失败次数':'IP 地址'}>
              {dialog==='bantime'||dialog==='maxretry'?<Select label={actions[dialog]} choices={dialog==='bantime'?banTimes:retries} value={value} onChange={setValue}/>:
                <TextInput autoFocus required value={value} readOnly={dialog==='unbanip'} placeholder="输入单个 IPv4 或 IPv6 地址" onChange={e=>setValue(e.target.value)}/>}
            </Field>
            {dialog==='banip'&&<Notice tone="warning">不能封禁当前客户端或平台连接来源。请确认备用登录方式可用。</Notice>}
            {error&&<Notice tone="error">{error}</Notice>}
          </div>
          <Actions>
            <Button onClick={()=>setDialog(null)} disabled={busy}>取消</Button>
            <Button type="submit" variant={dialog==='banip'?'danger':'primary'} busy={busy} disabled={!value.trim()||dialog==='banip'&&[me.ip,report.peer].includes(value.trim())}>{actions[dialog]}</Button>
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
    <CardHeading title={<span className="inline"><Network/> 监听端口 <span className="count">{report.listeners.length}</span></span>}>
      <SearchBox value={q} onChange={v=>{reset();setQ(v)}} placeholder="搜索协议或端口"/>
    </CardHeading>
    {!items.length?<Empty icon={ListFilter} title={report.hasSS?'无匹配结果':'未找到 ss 工具'}/>:<>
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
  const query=useRemote<Report>(node,'security')
  const {go}=useWorkspace()
  return <>
    <ToolHeader node={node} query={query} noTerminal>
      <Button icon={FileClock} onClick={()=>go('logs',node,'sshd.service')}>SSHD 日志</Button>
      <Button icon={BrickWall} onClick={()=>go('firewall',node)}>防火墙</Button>
    </ToolHeader>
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

