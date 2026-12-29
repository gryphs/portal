import { useMemo, type CSSProperties, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity, ArrowRight, ArrowUpRight, BellRing, Boxes, Clock3, Cpu, Database, FileClock, FolderClosed, HardDrive,
  Layers3, MemoryStick, Network, Plus, RefreshCw, Server, ShieldCheck, SquareTerminal, type LucideIcon,
} from 'lucide-react'
import { api } from '../api'
import { bytes, clock, dateTime, duration, percent } from '../format'
import { canManage, healthNames, type Health, type Host, type Snapshot } from '../model'
import { Button, CardHeading, CopyButton, ErrorState, Heading, Loading, Meter, Tip } from '../ui'
import { useWorkspace } from '../workspace'
import { GroupSelect, HostWarning, NodeActions, NodeInfoLine, NodeTable, useRefreshHost, Welcome } from './NodeList'
import { useHostDetails } from './history'
import { MountTable } from './MountTable'
import { Trend, type ChartPoint } from './Trend'
import './dashboard.css'

const tones:Record<Health,string>={online:'var(--green)',offline:'var(--red)',blocked:'var(--amber)',pending:'var(--blue)',disabled:'var(--subtle)'}
function Metric({icon:Icon,label,children,value,note,color}:{icon:LucideIcon;label:string;children?:ReactNode;value?:number;note:ReactNode;color:string}) {
  return <article className="card stat" style={{'--tone':color} as CSSProperties}>
    <div className="stat-label"><span><Icon/></span>{label}</div>
    <div className="stat-value">{children??(value==null?'—':<>{Number(value.toFixed(1))}<small>%</small></>)}</div>
    <div className="stat-foot"><span className="truncate">{note}</span>
      {value!=null&&<Meter value={value} color={color} label={false} warning={color!=="var(--green)"}/>}
    </div>
  </article>
}
function StatusChart({nodes,group}:{nodes:Host[];group?:string}) {
  const {go}=useWorkspace()
  let offset=0
  const parts=(['online','offline','blocked','pending','disabled'] as Health[]).map(status=>{
    const count=nodes.filter(h=>h.state.status===status).length
    const ratio=count/nodes.length*100
    const item={count,status,ratio,offset}
    offset+=ratio
    return item
  })
  const populated=parts.filter(p=>p.count)
  const fraction=parts[0].ratio
  const needsAction=parts[1].count+parts[2].count
  return <section className="card health-overview">
    <CardHeading title="节点可用性"><button className="link" onClick={()=>go('hosts',undefined,undefined,group)}>管理 <ArrowRight/></button></CardHeading>
    <div className="health-body">
      <div className="health-ring">
        <svg viewBox="0 0 124 124" aria-hidden="true">
          <circle cx="62" cy="62" r="52" stroke="var(--track)"/>
          {populated.map(p=><circle key={p.status} cx="62" cy="62" r="52" pathLength={100} stroke={tones[p.status]}
            strokeDasharray={Math.max(.15,p.ratio-(populated.length>1?Math.min(p.ratio/3,1.3):0))+' 100'} strokeDashoffset={-p.offset}/>)}
        </svg>
        <div><b>{percent(fraction)}</b><small>当前在线率</small></div>
      </div>
      <div className="health-legend">
        {parts.map(p=><button key={p.status} disabled={!p.count} onClick={()=>go('hosts',undefined,p.status,group)}>
          <span className="inline"><i className="dot" style={{color:tones[p.status]}}/>{healthNames[p.status]}</span><b>{p.count}</b>
        </button>)}
      </div>
    </div>
    {needsAction?<button className="health-summary issues" onClick={()=>go('hosts',undefined,'issue',group)}><Activity/>{needsAction} 个节点需要检查 <ArrowUpRight/></button>:
      <div className="health-summary"><ShieldCheck/>{fraction===100?'所有节点连接正常':parts[3].count?'正在等待节点采集':'当前没有离线或受阻的节点'}</div>}
  </section>
}

function Fleet() {
  const {me,hosts:all,edit,refresh,hostsError,loading,refreshing,dashboardGroup,setDashboardGroup}=useWorkspace()
  const groups=useMemo(()=>Array.from(new Set(all.map(h=>h.group))).sort(),[all])
  const group=dashboardGroup!==undefined&&groups.includes(dashboardGroup)?dashboardGroup:undefined
  const hosts=useMemo(()=>group===undefined?all:all.filter(h=>h.group===group),[all,group])
  const groupQuery=group===undefined?'':'?'+new URLSearchParams({group})
  const history=useQuery({queryKey:['host','fleet',group,hosts.some(h=>h.state.current)],queryFn:({signal})=>api<ChartPoint[]>('metrics'+groupQuery,{signal}),enabled:hosts.length>0,refetchInterval:20_000})
  const online=hosts.flatMap(h=>h.state.status==='online'&&h.state.current?[h.state.current]:[])
  const total=(fn:(m:Snapshot)=>number)=>online.reduce((sum,m)=>sum+fn(m),0)
  const avg=(fn:(m:Snapshot)=>number)=>online.length?total(fn)/online.length:undefined
  const last=hosts.map(h=>h.state.checked||'').sort().at(-1)
  const ram=total(m=>m.ram.total)
  const disk=total(m=>m.root.total)
  const diskUsed=total(m=>m.root.used)
  return <>
    <Heading title="集群概览" note={last?<span className="inline"><i className="dot status-online"/>最近采集 {clock(last)} · 每 20 秒刷新</span>:'集中管理 Linux 节点、SSH 会话与系统资源'}>
      {(groups.length>1||!!groups[0])&&<div className="dashboard-group"><GroupSelect groups={groups} value={group} onChange={setDashboardGroup}/></div>}
      {!!hosts.length&&<Button icon={RefreshCw} busy={refreshing} onClick={refresh}>刷新</Button>}
      {me.profile.role==='admin'&&!!hosts.length&&<Button variant="primary" icon={Plus} onClick={()=>edit()}>添加节点</Button>}
    </Heading>
    {loading?<Loading/>:hostsError?<ErrorState error={hostsError} retry={refresh}/>:!hosts.length?<Welcome/>:
      <div className="stack">
        <div className="stat-grid">
          <Metric icon={Server} label="在线节点" color="var(--green)" note={hosts.filter(h=>!h.disabled).length+' 个已启用'} value={online.length/hosts.length*100}>
            {online.length}<small> / {hosts.length}</small>
          </Metric>
          <Metric icon={Cpu} label="平均 CPU" color="var(--blue)" value={avg(m=>m.cpu)} note={online.length?'共 '+total(m=>m.cores)+' 个逻辑核':'暂无采样'}/>
          <Metric icon={MemoryStick} label="平均内存" color="var(--purple)" value={avg(m=>m.memory)} note={ram?bytes(total(m=>m.ram.used))+' / '+bytes(ram):'暂无采样'}/>
          <Metric icon={HardDrive} label="根分区使用率" color="var(--aqua)" value={disk?diskUsed/disk*100:undefined} note={disk?bytes(diskUsed)+' / '+bytes(disk):'暂无采样'}/>
        </div>
        <div className="trend-grid">
          <Trend fleet group={group} data={history.data} now={last?Date.parse(last):history.dataUpdatedAt} loading={history.isPending} error={history.error} retry={history.refetch}/>
          <StatusChart nodes={hosts} group={group}/>
        </div>
        <NodeTable compact initialGroup={group} key={group===undefined?'all':'g:'+group}/>
      </div>}
  </>
}

function DataLine({label,children}:{label:string;children:ReactNode}) {
  return <div><dt>{label}</dt><dd>{children||'—'}</dd></div>
}

function NodeDetail({node}:{node:Host}) {
  const {me,go,connect}=useWorkspace()
  const data=useHostDetails(node)
  const details=data.data?.host.revision===node.revision?data.data:undefined
  const current=details?.state.current||node.state.current
  const {check,pending}=useRefreshHost()
  const can=canManage(me.profile,node.id)&&!node.disabled
  return <>
    <Heading title={<span className="wrap-text">{node.name}</span>} note={<NodeInfoLine node={node}/>}>
      {can&&<>
        <Button busy={!!pending} icon={RefreshCw} onClick={()=>check(node)}>采集</Button>
        <Button variant="primary" icon={SquareTerminal} onClick={()=>connect(node)}>连接终端</Button>
      </>}
      <NodeActions node={node}/>
    </Heading>
    <div className="stack">
      <HostWarning node={node}/>
      {data.error&&<ErrorState error={data.error} retry={data.refetch}/>}
      {current&&<div className="stat-grid">
        <Metric icon={Cpu} label="CPU 使用率" value={current.cpu} color="var(--blue)" note={current.cores+' 核 · '+current.arch}/>
        <Metric icon={MemoryStick} label="内存使用率" value={current.memory} color="var(--purple)" note={bytes(current.ram.used)+' / '+bytes(current.ram.total)}/>
        <Metric icon={Database} label="根分区使用率" value={current.root.total?current.disk:undefined} color="var(--aqua)" note={bytes(current.root.used)+' / '+bytes(current.root.total)}/>
        <Metric icon={Clock3} label="连续运行" color="var(--green)" note={current.processes+' 个进程'}><span className="stat-uptime">{duration(current.uptime)}</span></Metric>
      </div>}
      <div className="trend-grid">
        <Trend host={node} data={details?.history} now={node.state.checked?Date.parse(node.state.checked):data.dataUpdatedAt} loading={data.isPending} error={data.error} retry={data.refetch}/>
        <section className="card">
          <CardHeading title="系统负载"><span className="small muted">{clock(current?.at)}</span></CardHeading>
          <div className="card-body">
            {current?<div className="load-card">
              <div className="load-averages">{current.load.map((n,i)=><div key={i}><b>{n.toFixed(2)}</b><small>{[1,5,15][i]} 分钟</small></div>)}</div>
              <dl className="data-lines">
                <DataLine label="交换空间">{current.swap.total?bytes(current.swap.used)+' / '+bytes(current.swap.total):'未启用'}</DataLine>
                <DataLine label="接收速率">{bytes(current.rx)}/s</DataLine>
                <DataLine label="发送速率">{bytes(current.tx)}/s</DataLine>
                <DataLine label="接收总量">{bytes(current.rxTotal)}</DataLine>
                <DataLine label="发送总量">{bytes(current.txTotal)}</DataLine>
              </dl>
            </div>:<span className="muted">暂无采样</span>}
          </div>
        </section>
      </div>
      <div className="detail-shortcuts">
        <Button icon={BellRing} onClick={()=>go('alerts',node,node.id)}>节点告警</Button>
        {can&&<>
        <Button icon={FolderClosed} onClick={()=>go('files',node)}>文件管理</Button>
        <Button icon={Layers3} onClick={()=>go('disk',node)}>存储分析</Button>
        <Button icon={Boxes} onClick={()=>go('services',node)}>系统服务</Button>
        <Button icon={Network} onClick={()=>go('firewall',node)}>防火墙</Button>
        <Button icon={FileClock} onClick={()=>go('logs',node)}>系统日志</Button>
        </>}
      </div>
      <div className="grid-two">
        <section className="card">
          <CardHeading title="系统信息"/>
          <dl className="card-body data-lines">
            <DataLine label="主机名">{current?.hostname}</DataLine>
            <DataLine label="操作系统">{current?.os}</DataLine>
            <DataLine label="内核版本">{current?.kernel}</DataLine>
            <DataLine label="处理器">{current?.processor}</DataLine>
            <DataLine label="最近采集">{dateTime(node.state.checked,true)}</DataLine>
            <DataLine label="采集耗时">{node.state.durationMs?node.state.durationMs+' ms':'—'}</DataLine>
          </dl>
        </section>
        <section className="card">
          <CardHeading title="连接信息"/>
          <dl className="card-body data-lines">
            <DataLine label="分组">{node.group||'未分组'}</DataLine>
            <DataLine label="标签">{node.tags.join(' · ')}</DataLine>
            <DataLine label="SSH 认证">{node.mode==='key'?'私钥':'密码'}</DataLine>
            <DataLine label="凭据更新">{dateTime(node.credentialChanged,true)}</DataLine>
            <DataLine label="主机指纹"><span className="inline min-zero"><Tip label={node.fingerprint}><span className="mono truncate">{node.fingerprint}</span></Tip><CopyButton text={node.fingerprint}/></span></DataLine>
            {can&&<DataLine label="备注">{node.note}</DataLine>}
          </dl>
        </section>
      </div>
      {current&&<MountTable node={node} mounts={current.mounts}/>}
    </div>
  </>
}

export default function Dashboard({detail}:{detail?:Host}) {
  return detail?<NodeDetail key={detail.id} node={detail}/>:<Fleet/>
}

