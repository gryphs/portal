import { useState } from 'react'
import { ArrowUpRight, Check, ChevronDown, CircleDashed, CircleHelp, FileClock, History, ListChecks, Minus, Radar, SearchCheck, ShieldAlert, TriangleAlert, X } from 'lucide-react'
import { clock, cx, dateTime } from '../../format'
import { Button, Empty, SearchBox, Segments, Select } from '../../ui'
import { useWorkspace } from '../../workspace'
import { Flag, type Target, usePages } from '../shared'
import { type Activity, type Assessment, type Finding, type Plane, type PlaneID, type Scan, checkNames, checkNote, coverage, explain, failure, levelLabel, planes } from './data'

export type View='findings'|'logins'|'history'
type OpenLogins=(ip?:string)=>void

function FindingRow({item:f,plane,node,openLogins}: Target & {item:Finding;plane:PlaneID;openLogins:OpenLogins}) {
  const {go}=useWorkspace()
  const [title,evidence,guide]=explain(f)
  const {label}=planes[plane]
  return <details className="probe-finding" data-level={f.level}>
    <summary>
      <span className="finding-level"><i className="dot"/>{levelLabel[f.level]}</span>
      <span className="finding-title"><b>{title}</b><span>{evidence}</span>
        {(f.login||f.cpu)&&<span className="finding-match">{f.login?'关联 SSH 成功登录':'关联持续高 CPU'}</span>}
      </span>
      <bdi dir="ltr" className="mono">{f.subject}</bdi>
      <span className="finding-plane">{label}</span>
      <ChevronDown/>
    </summary>
    <div className="finding-guide">
      {f.login&&<p><strong>同一账号</strong>{dateTime(f.login.at,true)} 从 <bdi dir="ltr">{f.login.ip}</bdi> 通过 {f.login.method} 登录成功。登录与配置变更的先后顺序仍需核实。</p>}
      {f.cpu&&<p><strong>同一进程</strong>主进程 PID {f.pid} 的线程 TID {f.cpu.tid} 已持续高负载 {f.cpu.seconds} 秒，最近区间占单核 {f.cpu.percent.toFixed(1)}%。</p>}
      <p><strong>复核建议</strong>{guide}</p>
      <div className="actions">
        {plane==='ssh'&&<Button size="sm" icon={FileClock} onClick={()=>openLogins(['ssh.sequence','ssh.failures','ssh.rootPassword'].includes(f.rule)?f.subject:'')}>查看认证记录</Button>}
        {f.login&&<Button size="sm" icon={FileClock} onClick={()=>openLogins(f.login?.ip)}>查看同来源认证</Button>}
        {f.unit&&<Button size="sm" icon={ArrowUpRight} onClick={()=>go('services',node,f.unit)}>查看服务</Button>}
        {!!f.pid&&<Button size="sm" icon={ArrowUpRight} onClick={()=>go('processes',node,String(f.pid))}>查看进程</Button>}
        {plane==='network'&&<Button size="sm" icon={ArrowUpRight} onClick={()=>go('firewall',node)}>查看防火墙</Button>}
        {plane==='identity'&&<Button size="sm" icon={FileClock} onClick={()=>go('logs',node)}>查看系统日志</Button>}
      </div>
    </div>
  </details>
}

function Findings({node,items,selected,clear,openLogins,stale}: Target & {
  items:Plane[];selected?:PlaneID;clear:()=>void;openLogins:OpenLogins;stale:boolean
}){
  const [level,setLevel]=useState('')
  const entries=items.flatMap(p=>p.findings.map(item=>({item,plane:p.id})))
    .filter(({item})=>!level||level===item.level)
    .sort((a,b)=>Number(b.item.level==='high')-Number(a.item.level==='high'))
  const total=items.reduce((sum,p)=>sum+(level==='review'?0:p.high)+(level==='high'?0:p.review),0)
  const incomplete=items.some(p=>p.complete<p.total)
  const {items:visible,pagination,reset}=usePages(entries,8)
  const title=level?'没有匹配的线索':stale?'上次检查没有返回线索':incomplete?'本轮检查尚未覆盖全部项目':'本轮未发现异常'
  return <>
    <div className="probe-filter">
      {selected?<button className="filter-token" onClick={clear} aria-label="清除平面筛选">{planes[selected].label}<X/></button>:<span>全部平面</span>}
      <span className="muted small">{total} 条线索</span>
      <div className="grow"/>
      <Select label="风险级别" value={level} onChange={v=>{reset();setLevel(v)}} choices={[['','全部级别'],['high','高风险'],['review','需关注']]}/>
    </div>
    {visible.length?<div className="probe-findings">
      {visible.map(({item,plane})=><FindingRow node={node} item={item} plane={plane} key={[item.rule,item.subject,item.value,item.count].join('/')} openLogins={openLogins}/>)}
    </div>:<Empty icon={incomplete||stale?CircleHelp:SearchCheck} title={title}
      note={stale?'请确认节点连接，等待新一轮探测。':incomplete?'仍有检查项待确认，请查看检查覆盖情况。':'结果只反映当前规则与可见数据。'}/>}
    {pagination}
    <p className="probe-footnote"><ShieldAlert/>{total>entries.length?'明细每个平面、每种级别最多保留 8 条。':''}线索需人工核实，平台不会自动封禁、停服或修改节点。</p>
  </>
}

function LoginEvents({activity:a,initial}:{activity:Activity;initial:string}) {
  const [ip,setIP]=useState(initial)
  const [exact,setExact]=useState(!!initial)
  const [result,setResult]=useState('')
  const needle=ip.trim().toLowerCase()
  const filtered=a.events.filter(e=>(!result||e.success===(result==='ok'))&&
    (exact?e.ip===ip:[e.ip,e.method,e.user||''].join(' ').toLowerCase().includes(needle)))
  const {items,pagination,reset}=usePages(filtered,8)
  function change(word:string,matchIP=false){setIP(word);setExact(matchIP);reset()}
  return <>
    <div className="probe-filter">
      <SearchBox placeholder="搜索 IP、账号或认证方式" value={ip} onChange={change}/>
      <div className="grow"/>
      <Select label="认证结果" value={result} onChange={v=>{setResult(v);reset()}} choices={[['','全部结果'],['failed','认证失败'],['ok','认证成功']]}/>
    </div>
    {a.sources.length>0&&<div className="probe-sources" role="group" aria-label="主要来源">
      {a.sources.map(s=><button type="button" key={s.ip} aria-pressed={exact&&ip===s.ip} onClick={()=>exact&&ip===s.ip?change(''):change(s.ip,true)}>
        <bdi dir="ltr" className="mono">{s.ip}</bdi><span>成功 {s.accepted}</span><span>失败 {s.failed}</span>
      </button>)}
    </div>}
    {items.length?<div className="probe-events">
      {items.map((e,i)=><div className="probe-event" key={e.at+i}>
        <time title={dateTime(e.at,true)} dateTime={e.at}>{clock(e.at)}</time>
        <Flag dot tone={e.success?'success':'error'}>{e.success?'成功':'失败'}</Flag>
        <bdi dir="ltr" className="mono">{e.ip}</bdi>
        <span className="event-user">{e.user||(e.success?'未知账号':'已隐去')}</span>
        <code>{e.method}</code>
      </div>)}
    </div>:<Empty icon={FileClock} title="没有匹配的认证记录" note={ip||result?'请尝试清除筛选条件。':'仅统计识别到的 SSH 成功与失败事件。'}/>}
    {pagination}
    <p className="probe-footnote">{a.source} · 截至 {dateTime(a.until,true)} 的 15 分钟。明细保留最近 {a.events.length} 条，来源按失败次数列出前 6 项。时间使用浏览器时区。</p>
  </>
}

const columns=Object.keys(planes) as PlaneID[]
const levelIcon={high:ShieldAlert,review:TriangleAlert,clear:Check,unknown:CircleHelp}

function Record({scan}:{scan:Scan}){
  const level=scan.reason?'未完成':levelLabel[scan.level]
  return <details className="probe-record" data-level={scan.level}>
    <summary>
      <span className="record-time">
        <time title={dateTime(scan.at,true)} dateTime={scan.at}>{clock(scan.at)}</time>
        <small>{dateTime(scan.at,true).slice(5,10)} · {scan.manual?'手动':'自动'}</small>
      </span>
      <span className="record-planes">
        {columns.map(id=>{
          const risk=scan.planes?.find(p=>p.id===id)
          const Icon=risk?levelIcon[risk.level]:Minus
          const text=planes[id].label+' · '+(risk?levelLabel[risk.level]:'未完成')
          return <span key={id} title={text} data-level={risk?.level||'unknown'}><Icon/><span className="probe-live">{text}</span></span>
        })}
      </span>
      <span className="record-summary"><b>{level}</b><small>{scan.reason?'展开看原因':'高风险 '+scan.high+' · 需关注 '+scan.review}</small></span>
      <ChevronDown/>
    </summary>
    <div className="record-detail">
      {scan.planes?.map(p=><div key={p.id} data-level={p.level}>
        <strong>{planes[p.id].label}</strong>
        <b>{levelLabel[p.level]}</b>
        <span>高风险 {p.high} · 需关注 {p.review}</span>
        <span>完整检查 {p.complete}/{p.total}</span>
      </div>)}
      <p>{scan.reason?failure[scan.reason]||'探测未完成':'完整检查 '+scan.complete+'/'+scan.total} · 耗时 {scan.durationMs||'<1'} ms</p>
    </div>
  </details>
}

export function ProbeHistory({history}:{history:Scan[]}){
  const {items,pagination}=usePages([...history].reverse(),8)
  return <>
    <div className="probe-matrix">
      <div className="record-head" aria-hidden="true">
        <span>探测时间</span>
        <span className="record-planes">{columns.map(id=><span key={id}>{planes[id].label.replace(/ ?平面$/,'')}</span>)}</span>
        <span>本轮评估</span>
      </div>
      {items.map(h=><Record scan={h} key={h.at}/>)}
    </div>
    {pagination}
    <p className="probe-footnote">最多保留 30 轮摘要。时间窗口可能重叠，线索不跨轮累加。平台重启或节点配置更新后清空。</p>
  </>
}

function Checks({items,clear,selected}:{items:Plane[];clear:()=>void;selected?:PlaneID}){
  return <section className="card probe-coverage" id="probe-coverage" tabIndex={-1} aria-label="检查覆盖情况">
    <div className="row"><h2 className="inline"><ListChecks/> 检查覆盖</h2>
      {selected?<button className="link" onClick={clear}>显示全部</button>:<span className="muted small">展开查看规则</span>}
    </div>
    {items.map(p=><div key={p.id} className="probe-check-group">
      {p.checks.map(c=>{
        const complete=c.status==='complete'
        const Icon=complete?Check:c.status==='warming'?CircleDashed:CircleHelp
        return <details className="probe-check" key={c.id} data-coverage={c.status}>
          <summary>
            <Icon/><span>{checkNames[c.id]}</span>
            <span className="check-value">{complete?c.count+' 项':coverage[c.status]}</span><ChevronDown/>
          </summary>
          <p>{checkNote(c)}</p>
        </details>
      })}
    </div>)}
  </section>
}

export function Evidence({node,data,history,view,selectView,selected,clear,openLogins,source,stale}: Target & {
  data:Assessment;history:Scan[];view:View;selectView:(view:View)=>void;selected?:PlaneID;clear:()=>void;openLogins:OpenLogins;source:{ip:string;key:number};stale:boolean
}){
  const items=selected?data.planes.filter(p=>p.id===selected):data.planes
  return <div className="probe-detail">
    <section className="card probe-evidence" tabIndex={-1} id="probe-findings" aria-label="安全线索与历史">
      <div className="probe-views">
        <Segments<View> value={view} label="查看探测结果" onChange={selectView} options={[
          ['findings',<><Radar/>风险线索</>],['logins',<><FileClock/>SSH 登录</>],['history',<><History/>探测历史</>],
        ]}/>
        <span className={cx('small',stale?'danger':'muted')}>{stale?'上次结果':clock(data.at)}</span>
      </div>
      {view==='findings'?<Findings key={selected||'all'} node={node} items={items} selected={selected} clear={clear} openLogins={openLogins} stale={stale}/>:
        view==='history'?<ProbeHistory history={history}/>:data.ssh?<LoginEvents key={source.key} activity={data.ssh} initial={source.ip}/>:
        <Empty icon={CircleHelp} title="SSH 认证记录不可用" note="查看检查覆盖情况，确认日志来源与 SSH 身份的读取权限。"/>}
    </section>
    <Checks items={items} selected={selected} clear={clear}/>
  </div>
}
