import { useState } from 'react'
import { Activity, ArrowLeft, ArrowUpRight, Boxes, Cpu, FileClock, FolderOpen, Layers, MemoryStick, RefreshCw, Repeat2 } from 'lucide-react'
import { bytes, connection, dirname } from '../format'
import { Actions, Button, CopyButton, IconButton, LiteralPath, Modal, Notice, Segments } from '../ui'
import { useWorkspace } from '../workspace'
import { Flag, Result, type Target, useRemote } from './shared'
import './inspect.css'

export const states:Record<string,string>={active:'已启动',inactive:'已停止',failed:'失败',activating:'启动中',deactivating:'停止中',reloading:'重载中'}
export const enabled:Record<string,string>={enabled:'已启用',disabled:'已禁用',static:'静态',masked:'已屏蔽',alias:'别名',generated:'自动生成'}
export const canInspect=(name:string)=>/^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]{0,245}\.service$/.test(name)&&!name.endsWith('@.service')
type Details={
  name:string;aliases:string[];protected:boolean;locked:boolean;load:string;active:string;sub:string;enabled:string;fragment:string
  type:string;user:string;dynamic:boolean;mainPid:number;restart:string;restarts?:number;canReload:boolean
  result:string;exitCode:string;exitStatus:string;started:string;changed:string
  tasks?:number;memory?:number;memoryPeak?:number;cpuSeconds?:number
  requires:string[];wants:string[];partOf:string[];requiredBy:string[];wantedBy:string[];triggeredBy:string[];truncated:boolean
  conflicts:string[];conflictedBy:string[];boundBy:string[];consistsOf:string[];propagatesStopTo:string[]
  bindsTo:string[];upholds:string[];propagatesReloadTo:string[]
}
const groups=[
  ['requires','强依赖','Requires'],['wants','弱依赖','Wants'],['partOf','隶属于','PartOf'],
  ['requiredBy','被强依赖','RequiredBy'],['wantedBy','被弱依赖','WantedBy'],['triggeredBy','触发来源','TriggeredBy'],
  ['conflicts','冲突单元','Conflicts'],['conflictedBy','反向冲突','ConflictedBy'],['boundBy','被绑定','BoundBy'],
  ['consistsOf','联动单元','ConsistsOf'],['propagatesStopTo','停止传播目标','PropagatesStopTo'],
  ['bindsTo','绑定目标','BindsTo'],['upholds','持续拉起','Upholds'],['propagatesReloadTo','重载传播目标','PropagatesReloadTo'],
] as const
const restart:Record<string,string>={no:'不自动重启',always:'总是重启','on-failure':'失败时重启','on-success':'成功时重启','on-abnormal':'异常时重启','on-abort':'中止时重启','on-watchdog':'看门狗超时'}
const exits:Record<string,string>={'1':'退出码','2':'终止信号','3':'崩溃信号'}

export function ServiceDetail({node,initial,close}:Target&{initial:string;close:()=>void}){
  const [trail,setTrail]=useState([initial])
  const [tab,setTab]=useState<'runtime'|'relations'>('runtime')
  const name=trail.at(-1)!
  const query=useRemote<Details>(node,'services/detail?name='+encodeURIComponent(name))
  const {go}=useWorkspace()
  function open(unit:string){
    setTrail(list=>[...list.slice(-19),unit])
    setTab('runtime')
  }
  return <Modal title="服务详情" description={node.name+' · '+connection(node)} onClose={close} className="inspect-modal" wide>
    <div className="inspect-title">
      {trail.length>1&&<IconButton icon={ArrowLeft} label="返回上个服务" onClick={()=>{setTrail(list=>list.slice(0,-1));setTab('relations')}}/>}
      <Boxes/>
      <b className="mono">{name}</b>
      <CopyButton text={name} label="复制服务名称"/>
      <span className="grow"/>
      <IconButton busy={query.isFetching} icon={RefreshCw} label="刷新服务详情" onClick={()=>query.refetch()}/>
    </div>
    <Result query={query}>{d=><>
      <div className="inspect-tabs">
        <Segments value={tab} options={[['runtime','运行信息'],['relations','依赖关系']]} onChange={setTab} label="服务信息"/>
        <Flag dot tone={d.active==='active'?'success':d.active==='failed'?'error':'neutral'}>{states[d.active]||d.active} · {d.sub}</Flag>
      </div>
      {tab==='runtime'?<>
        <div className="inspect-metrics">
          <div><span><Activity/>主进程 PID</span><strong>{d.mainPid||'—'}</strong></div>
          <div><span><MemoryStick/>当前内存</span><strong>{bytes(d.memory)}</strong></div>
          <div><span><Cpu/>累计 CPU</span><strong>{d.cpuSeconds==null?'—':+d.cpuSeconds.toFixed(2)+' s'}</strong></div>
          <div><span><Repeat2/>自动重启</span><strong>{d.restarts??'—'}</strong></div>
        </div>
        {d.protected&&<Notice>{d.locked?'该系统服务仅可查看，所有变更均受保护。':'关键服务。停止、重启、重载和禁用自启均受保护。'}</Notice>}
        {d.active==='failed'&&<Notice tone="error">运行失败 · {d.result||'原因未知'}{exits[d.exitCode]?' · '+exits[d.exitCode]+' '+d.exitStatus:''}，请检查服务日志。</Notice>}
        {name!==d.name&&<Notice>这是别名。请在主服务 {d.name} 下进行变更。</Notice>}
        <dl className="inspect-grid">
          <div><dt>开机自启</dt><dd>{enabled[d.enabled]||d.enabled||'—'}</dd></div>
          <div><dt>服务类型</dt><dd>{d.type||'—'} · {d.load}</dd></div>
          {!!d.triggeredBy.length&&<div className="long"><dt>触发来源</dt><dd>
            <span className="mono">{d.triggeredBy.join(' · ')}</span>
            <p className="ops-caption">这些单元可按需启动服务。即使禁用服务自启，也要单独检查触发来源的状态。</p>
          </dd></div>}
          <div><dt>运行用户</dt><dd>{d.user||(d.dynamic?'动态用户':'系统默认')}{d.dynamic&&d.user?' · 动态':''}</dd></div>
          <div><dt>重启策略</dt><dd>{restart[d.restart]||d.restart||'—'}</dd></div>
          <div><dt>任务数</dt><dd>{d.tasks??'—'}</dd></div>
          <div><dt>峰值内存</dt><dd>{bytes(d.memoryPeak)}</dd></div>
          <div><dt>支持重载</dt><dd>{d.canReload?'是':'否'}</dd></div>
          <div><dt>上次结果</dt><dd>{d.result||'—'}</dd></div>
          {!!d.started&&<div className="long"><dt>上次启动</dt><dd>{d.started}</dd></div>}
          {!!d.changed&&<div className="long"><dt>状态变更</dt><dd>{d.changed}</dd></div>}
          {d.fragment&&<div className="long"><dt>单元文件</dt><dd>
            <button type="button" className="inspect-link mono" onClick={()=>go('files',node,dirname(d.fragment))} title="打开所在目录"><FolderOpen/><LiteralPath value={d.fragment}/></button>
          </dd></div>}
          {!!d.aliases.length&&<div className="long"><dt>服务别名</dt><dd>{d.aliases.join(' · ')}</dd></div>}
        </dl>
      </>:<div className="inspect-relations">
        {groups.map(([key,label,raw])=><div key={key}>
          <div className="small muted"><Layers/>{label} · {raw}</div>
          <div>{d[key].length?d[key].map((unit,i)=>canInspect(unit)&&unit!==name?
            <button key={i} className="mono" type="button" onClick={()=>open(unit)}>{unit}<ArrowUpRight/></button>:
            <span className="mono" key={i}>{unit}</span>):<small className="muted">无</small>}</div>
        </div>)}
        {d.truncated&&<Notice>别名和各类依赖最多显示 64 项。</Notice>}
        <p className="ops-caption">展示 systemd 当前已加载的直接关系。启动先后顺序由其他属性决定。</p>
      </div>}
      <Actions>
        <Button onClick={close}>关闭</Button>
        {d.mainPid>0&&<Button icon={Activity} onClick={()=>go('processes',node,String(d.mainPid))}>查看进程</Button>}
        <Button icon={FileClock} variant="primary" onClick={()=>go('logs',node,d.name)}>服务日志</Button>
      </Actions>
    </>}</Result>
  </Modal>
}
