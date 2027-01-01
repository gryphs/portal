import { useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, ArrowLeft, ArrowUpRight, Boxes, Cpu, MemoryStick, Network, Pause, Play, RefreshCw, SquareStack } from 'lucide-react'
import { api, nodePath } from '../api'
import { bytes, clock, connection, duration, percent } from '../format'
import { Actions, Button, IconButton, Modal } from '../ui'
import { useWorkspace } from '../workspace'
import { Flag, Result, type Target } from './shared'
import './inspect.css'

export const statuses:Record<string,string>={S:'等待',D:'不可中断',R:'运行',Z:'僵尸',T:'已停止',I:'空闲',t:'跟踪中',X:'退出'}
type Inspect={
  pid:number;version:string;name:string;parent:number;state:string;uid:number;gid:number;threads:number;nice:number
  cpuSeconds?:number;age?:number;rss?:number;rssPeak?:number;virtual?:number;swap?:number
  read?:number;written?:number;voluntary?:number;preemptions?:number;service:string
}
type Selection={pid:number;version?:string}
function rate(curr:number|undefined,last:number|undefined,seconds:number){
  return curr!==undefined&&last!==undefined&&curr>=last&&seconds>.5?(curr-last)/seconds:undefined
}
function speed(n?:number){return n==null?'—':bytes(n)+'/s'}

export function ProcessDetail({node,pid,close}:Target&{pid:number;close:()=>void}){
  return <Modal title="进程详情" description={node.name+' · '+connection(node)} onClose={close} className="inspect-modal" wide>
    <ProcessInspection node={node} pid={pid} close={close}/>
  </Modal>
}

export function ProcessInspection({node,pid,version,close}:Target&Selection&{close:()=>void}){
  const [trail,setTrail]=useState<Selection[]>([{pid,version}])
  const selected=trail.at(-1)!
  return <Snapshot key={selected.pid} node={node} selection={selected} close={close}
      back={trail.length>1?()=>setTrail(list=>list.slice(0,-1)):undefined}
      parent={d=>setTrail(list=>[...list.slice(-19,-1),{pid:d.pid,version:d.version},{pid:d.parent}])}/>
}

function Snapshot({node,selection,back,parent,close}:Target&{selection:Selection;back?:()=>void;parent:(d:Inspect)=>void;close:()=>void}){
  const {go}=useWorkspace()
  const [live,setLive]=useState(false)
  const previous=useRef<{info:Inspect;at:number}|null>(null)
  const query=useQuery({
    queryKey:['remote',node.id,node.revision,'processes/detail',selection.pid,selection.version],
    queryFn:async({signal})=>{
      const last=previous.current
      const version=last?.info.version||selection.version
      const path='processes/detail?pid='+selection.pid+(version?'&version='+version:'')
      const d=await api<Inspect>(nodePath(node,path),{revision:node.revision,signal})
      signal.throwIfAborted()
      const now=performance.now()
      const seconds=(now-(last?.at??now))/1000
      previous.current={info:d,at:now}
      const cpu=rate(d.cpuSeconds,last?.info.cpuSeconds,seconds)
      return {...d,cpu:cpu==null?undefined:cpu*100,elapsed:seconds,
        reading:rate(d.read,last?.info.read,seconds),writing:rate(d.written,last?.info.written,seconds)}
    },
    staleTime:0,gcTime:0,refetchOnReconnect:false,refetchInterval:info=>!live||info.state.error?false:5000,
  })
  return <>
    <div className="inspect-title">
      {back&&<IconButton label="返回子进程" icon={ArrowLeft} onClick={back}/>}
      <Activity/>
      <b className="mono">{query.data?.name||'PID'} · {selection.pid}</b>
      <span className="grow"/>
      <IconButton busy={query.isFetching} icon={RefreshCw} label="刷新进程详情" onClick={()=>query.refetch()}/>
    </div>
    <Result query={query}>{d=><>
      <div className="inspect-tabs">
        <span className="inline small muted"><Flag dot tone={d.state==='R'?'success':d.state==='Z'?'error':'neutral'}>{statuses[d.state]} {d.state}</Flag>{clock(new Date(query.dataUpdatedAt).toISOString())}</span>
        <Button size="sm" variant={live?'soft':'default'} icon={live?Pause:Play} onClick={()=>setLive(!live)}>{live?'暂停跟踪':'每 5 秒跟踪'}</Button>
      </div>
      <div className="inspect-metrics">
        <div><span><SquareStack/>线程数</span><strong>{d.threads}</strong></div>
        <div><span><MemoryStick/>常驻内存</span><strong>{bytes(d.rss)}</strong></div>
        <div><span><Cpu/>累计 CPU</span><strong>{d.cpuSeconds==null?'—':+d.cpuSeconds.toFixed(2)+' s'}</strong></div>
        <div><span><Network/>运行时长</span><strong>{duration(d.age)}</strong></div>
      </div>
      <dl className="inspect-grid">
        <div><dt>父进程</dt><dd>{d.parent&&d.parent!==d.pid?
          <button type="button" className="inspect-link mono" onClick={()=>parent(d)}>PID {d.parent}<ArrowUpRight/></button>:'—'}</dd></div>
        <div><dt>UID / GID</dt><dd>{d.uid} / {d.gid}</dd></div>
        <div><dt>虚拟内存</dt><dd>{bytes(d.virtual)}</dd></div>
        <div><dt>峰值常驻</dt><dd>{bytes(d.rssPeak)}</dd></div>
        <div><dt>交换空间</dt><dd>{bytes(d.swap)}</dd></div>
        <div><dt>Nice 值</dt><dd>{d.nice}</dd></div>
        <div><dt>累计读取</dt><dd>{bytes(d.read)}</dd></div>
        <div><dt>累计写入</dt><dd>{bytes(d.written)}</dd></div>
        <div><dt>主动切换</dt><dd>{d.voluntary?.toLocaleString()??'—'}</dd></div>
        <div><dt>被动切换</dt><dd>{d.preemptions?.toLocaleString()??'—'}</dd></div>
      </dl>
      <div className="process-delta">
        {d.elapsed>.5?<><span>近 {Math.round(d.elapsed)} 秒</span><b>CPU {percent(d.cpu)}</b><b>读 {speed(d.reading)}</b><b>写 {speed(d.writing)}</b></>:
          <span>刷新或开启跟踪，可查看两次采样间的 CPU 使用率和 I/O 速率。</span>}
      </div>
      <p className="ops-caption">按 PID 和启动标识跟踪。仅读取进程名和统计信息，部分计数需要额外权限。</p>
      <Actions>
        <Button onClick={close}>关闭</Button>
        {d.service&&<Button className="process-unit" variant="primary" icon={Boxes} onClick={()=>go('services',node,d.service)}><span className="truncate">{d.service}</span></Button>}
      </Actions>
    </>}</Result>
  </>
}
