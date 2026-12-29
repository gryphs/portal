import { useMemo, useState } from 'react'
import { Activity, ArrowUpRight, BellOff, BellRing, Check, ChevronRight, CircleCheck, Cpu, HardDrive, History, MemoryStick, RefreshCw, ServerOff, ShieldAlert, SlidersHorizontal, type LucideIcon } from 'lucide-react'
import { toast } from 'sonner'
import { message, nodePost } from '../api'
import { cx, dateTime, duration, percent } from '../format'
import { canManage, reasons, type Host } from '../model'
import { Flag, Result, usePages } from '../operations/shared'
import { Actions, Button, Empty, Heading, Modal, Notice, SearchBox, Select, useConfirm } from '../ui'
import { nodeSearch, useWorkspace } from '../workspace'
import { RulePanel, SilencePanel } from './Controls'
import { kinds, refreshAlerts, useAlerts, type Incident, type Kind, type Report, type Rules, type Silence } from './data'
import '../operations/operations.css'
import './alerts.css'

const icons:Record<Kind,LucideIcon>={cpu:Cpu,memory:MemoryStick,disk:HardDrive,offline:ServerOff,blocked:ShieldAlert}
type Tab='open'|'pending'|'recent'|'silences'
const tabs:[Tab,string,LucideIcon][]=[['pending','待处理',BellRing],['open','未恢复',Activity],['silences','维护静默',BellOff],['recent','最近结束',History]]
const isLink=(a:Incident)=>a.kind==='blocked'||a.kind==='offline'
function reason(a:Incident){
  if(isLink(a))return reasons[a.reason||'']||'无法连接目标节点'
  return '触发值 '+percent(a.value)+' · 阈值 '+percent(a.threshold)+' · 连续 '+a.checks+' 次'
}
function Tag({item,mute}:{item:Incident;mute?:Silence}){
  if(item.resolved)return <Flag tone="success" dot>已结束</Flag>
  if(item.acknowledged)return <Flag tone="info" dot>已确认</Flag>
  if(mute&&item.kind!=='blocked')return <Flag dot>已静默</Flag>
  return <Flag tone={isLink(item)?'error':'warning'} dot>待处理</Flag>
}
function Detail({item,host,mute,now,close,ack,silence}:{
  item:Incident;host?:Host;mute?:Silence;now:string;close:()=>void
  ack:(a:Incident,h:Host)=>void;silence:(id:string)=>void
}){
  const {me,go,edit}=useWorkspace()
  const enabled=host&&host.revision===item.revision&&!host.disabled
  const allowed=enabled&&canManage(me.profile,host.id)
  const elapsed=Math.max(0,(Date.parse(item.resolved||now)-Date.parse(item.at))/1000)
  return <Modal title={kinds[item.kind]} description={host?host.name+' · '+host.address:'节点已变更'} onClose={close}>
    <div className="form-stack">
      <Notice tone={item.resolved?'positive':'warning'}>{reason(item)}</Notice>
      <dl className="data-lines">
        <div><dt>处理状态</dt><dd><Tag item={item} mute={mute}/></dd></div>
        <div><dt>触发时间</dt><dd>{dateTime(item.at,true)}</dd></div>
        <div><dt>持续时间</dt><dd>{duration(elapsed)}</dd></div>
        {item.acknowledged&&<div><dt>已确认</dt><dd>{item.by&&item.by+' · '}{dateTime(item.acknowledged,true)}</dd></div>}
        {item.resolved&&<div><dt>结束时间</dt><dd>{dateTime(item.resolved,true)}</dd></div>}
        {mute&&!item.resolved&&<div><dt>维护静默至</dt><dd>{dateTime(mute.until,true)}{item.kind==='blocked'&&' · 此告警例外'}</dd></div>}
      </dl>
      {enabled&&<div className="actions">
        <Button size="sm" onClick={()=>go('detail',host)}>查看节点 <ArrowUpRight/></Button>
        {allowed&&!isLink(item)&&<Button size="sm" onClick={()=>go(item.kind==='disk'?'disk':'processes',host)}>
          {item.kind==='disk'?'存储分析':'进程监控'} <ArrowUpRight/>
        </Button>}
        {item.kind==='blocked'&&me.profile.role==='admin'&&<Button size="sm" onClick={()=>{close();edit(host)}}>检查连接配置</Button>}
        {!item.resolved&&item.kind!=='blocked'&&me.profile.role==='admin'&&<Button size="sm" onClick={()=>silence(host.id)}>{mute?'调整静默':'维护静默'}</Button>}
      </div>}
    </div>
    <Actions>
      <Button onClick={close}>返回</Button>
      {allowed&&!item.acknowledged&&!item.resolved&&<Button variant="primary" icon={Check} onClick={()=>ack(item,host)}>确认告警</Button>}
    </Actions>
  </Modal>
}

function Content({data,filter,setFilter,editSilence}:{data:Report;filter:string;setFilter:(id:string)=>void;editSilence:(host:string)=>void}){
  const {hosts,me}=useWorkspace()
  const [tab,setTab]=useState<Tab>('open')
  const [text,setText]=useState('')
  const [kind,setKind]=useState('')
  const [selected,setSelected]=useState<Incident|null>(null)
  const [busy,setBusy]=useState('')
  const confirm=useConfirm()
  const nodes=useMemo(()=>new Map(hosts.map(n=>[n.id,n])),[hosts])
  const mutes=useMemo(()=>new Map(data.silences.map(s=>[s.host,s])),[data])
  const labels:Record<Tab,number>={pending:data.pending,open:data.open,silences:data.silences.length,recent:data.recent.length}
  const current=selected&&[...data.active,...data.recent].find(a=>a.id===selected.id)
  const rows=useMemo(()=>{
    const source:(Incident|Silence)[]=tab==='silences'?data.silences:tab==='recent'?data.recent:data.active
    const search=text.trim().toLowerCase()
    return source.filter(item=>{
      if('kind' in item){
        if(tab==='pending'&&(item.acknowledged||item.kind!=='blocked'&&mutes.has(item.host)))return false
        if(kind&&item.kind!==kind)return false
      }
      const node=nodes.get(item.host)
      return !search||node&&nodeSearch(node).includes(search)
    })
  },[tab,data,kind,text,nodes,mutes])
  const {items,pagination,reset}=usePages(rows,15)
  async function ack(item:Incident,node:Host){
    if(busy)return
    if(!await confirm({title:'确认接手此告警？',description:<>
      <strong>{node.name} · {kinds[item.kind]}</strong> 将对团队标记为已确认。采集继续进行，异常恢复后自动结束。
    </>,confirm:'确认接手'}))return
    setBusy(item.id)
    try{
      await nodePost(node,'alerts/ack',{id:item.id})
      toast.success('已确认 '+node.name+' 的告警')
      setSelected(null)
    }catch(err){toast.error(message(err))}finally{setBusy('');void refreshAlerts()}
  }
  return <>
    {data.degraded&&<Notice tone="warning">部分告警变更未能持久保存，请检查平台磁盘和服务日志。</Notice>}
    <div className="alert-counts">
      {tabs.map(([id,label,Icon])=><button key={id} type="button" className={cx('card','alert-count','count-'+id)}
        aria-pressed={tab===id} onClick={()=>{setTab(id);reset();setKind('');setText('')}}>
        <span><Icon/>{label}</span>
        <b>{labels[id]}{id==='recent'&&data.truncated?'+':''}</b>
      </button>)}
    </div>
    <section className="card alert-list">
      <div className="tools-row">
        <SearchBox placeholder="搜索节点、IP 或分组" value={text} onChange={v=>{setText(v);reset()}}/>
        <Select label="告警节点" value={filter} onChange={setFilter} choices={[['','全部节点'],...hosts.map((n):[string,string]=>[n.id,n.name])]}/>
        {tab!=='silences'&&<Select label="告警类型" value={kind} onChange={v=>{setKind(v);reset()}} choices={[['','全部类型'],...Object.entries(kinds)]}/>}
        <div className="grow"/>
        <span className="small muted hide-mobile">{tab==='recent'?'每节点保留最近 24 条，合计展示至多 250 条':tab==='silences'?'SSH 校验受阻持续提醒':data.acknowledged+' 条已确认 · '+data.muted+' 条已静默'}</span>
      </div>
      {items.length===0?<Empty icon={CircleCheck}
        title={text||kind?'没有匹配的记录':tab==='recent'?'暂无已结束的告警':tab==='silences'?'没有维护中的节点':tab==='pending'?'暂无待处理告警':'没有未恢复的告警'}
        note={text||kind?'请尝试其他关键词或告警类型。':tab==='open'?'节点异常达到规则设定的触发条件后，将在此显示。':undefined}/>:
      <div className="alert-rows">
        {items.map(item=>{
          const host=nodes.get(item.host)
          const valid=host&&host.revision===item.revision&&!host.disabled
          const alert='kind' in item
          const Icon=alert?icons[item.kind]:BellOff
          const tone=!alert?'muted':item.resolved?'clear':isLink(item)?'error':'warn'
          return <div key={item.id} className="alert-row">
            <div className={'alert-symbol '+tone}><Icon/></div>
            <div className="alert-title">
              <strong className="truncate">{alert?kinds[item.kind]:host?.name||'节点已移除'}</strong>
              <span className="muted truncate" title={alert?reason(item):''}>{alert?reason(item):host?.address}</span>
            </div>
            <div className="alert-node">
              <strong className="truncate">{alert?host?.name||'节点已移除':'维护静默'}</strong>
              <span className="muted truncate">{alert?host?.group||'未分组':item.by||'生效中'}</span>
            </div>
            <div className="alert-date">
              {alert?<Tag item={item} mute={mutes.get(item.host)}/>:<Flag tone="info">静默至</Flag>}
              <time>{dateTime(alert?item.resolved||item.at:item.until)}</time>
            </div>
            <div className="right-actions">
              {alert?<>{valid&&canManage(me.profile,host.id)&&!item.resolved&&!item.acknowledged&&<Button size="sm" busy={busy===item.id} onClick={()=>ack(item,host)}>确认</Button>}
                <Button size="sm" variant="ghost" onClick={()=>setSelected(item)}>详情 <ChevronRight/></Button></>:
                me.profile.role==='admin'&&valid&&<Button size="sm" onClick={()=>editSilence(host.id)}>调整静默</Button>}
            </div>
          </div>
        })}
      </div>}
      {pagination}
    </section>
    <section className="card alert-foot">
      <SlidersHorizontal/><span>当前阈值</span>
      <span>CPU <b>{data.rules.cpu}%</b></span><span>内存 <b>{data.rules.memory}%</b></span><span>根分区 <b>{data.rules.disk}%</b></span>
      <span>连续 <b>{data.rules.consecutive}</b> 次触发</span>
      <span>离线 <b>{data.rules.offline}</b> 次触发</span>
    </section>
    {current&&<Detail item={current} now={data.at} host={nodes.get(current.host)} mute={mutes.get(current.host)} close={()=>setSelected(null)}
      ack={ack} silence={id=>{setSelected(null);editSilence(id)}}/>}
  </>
}

export default function Alerts(){
  const {me,location,hosts}=useWorkspace()
  const [filter,setFilter]=useState(location.target||'')
  const [rules,setRules]=useState<Rules|null>(null)
  const [silence,setSilence]=useState<{host:string;existing:Silence[]}|null>(null)
  const query=useAlerts(filter)
  const admin=me.profile.role==='admin'
  const editSilence=(host:string)=>setSilence({host,existing:query.data?.silences||[]})
  return <>
    <Heading title="告警中心" note="集中查看节点异常与恢复记录 · 每 20 秒刷新">
      <Button icon={RefreshCw} busy={query.isFetching} onClick={()=>void refreshAlerts()}>刷新</Button>
      <Button icon={SlidersHorizontal} disabled={!query.data} onClick={()=>setRules(query.data!.rules)}>告警规则</Button>
      {admin&&<Button icon={BellOff} disabled={!query.data||!hosts.some(h=>!h.disabled)} variant="primary" onClick={()=>editSilence(filter)}>维护静默</Button>}
    </Heading>
    <div className="stack alert-page">
      <Result query={query}>{data=><Content data={data} filter={filter} setFilter={setFilter} editSilence={editSilence}/>}</Result>
    </div>
    {rules&&<RulePanel initial={rules} editable={admin} close={()=>setRules(null)}/>}
    {silence&&<SilencePanel initialHost={silence.host} existing={silence.existing} close={()=>setSilence(null)}/>}
  </>
}
