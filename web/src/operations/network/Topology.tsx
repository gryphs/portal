import { memo, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react'
import Panzoom, { type PanzoomObject } from '@panzoom/panzoom'
import {
  Activity, ArrowDown, ArrowUp, Box, ChevronRight, CircleHelp, Cpu, Globe2, LockKeyhole,
  Maximize, Minus, Monitor, Network, Plus, RotateCcw, Waypoints,
} from 'lucide-react'
import { bytes, cx } from '../../format'
import { IconButton } from '../../ui'
import { allowed, binding, count, endpointKey, exposure, ownerName, uncertain, type Endpoint } from './model'

const sources=[
  {id:'external',name:'外网',icon:Globe2,note:'非内网来源'},
  {id:'internal',name:'内网',icon:Network,note:'局域网 / 容器'},
  {id:'unknown',name:'待确认',icon:CircleHelp,note:'证据不完整'},
  {id:'blocked',name:'已阻断',icon:LockKeyhole,note:'无放行路径'},
  {id:'local',name:'仅本机',icon:Monitor,note:'回环地址'},
] as const
type Source=typeof sources[number]['id']
function origins(e:Endpoint):Source[]{
  if(e.internal==='local')return ['local']
  const result:Source[]=[]
  if(allowed(e.external))result.push('external')
  if(allowed(e.internal))result.push('internal')
  if(uncertain(e))result.push('unknown')
  return result.length?result:['blocked']
}

const desktop={width:976,step:92,node:172,port:302,end:542,process:754}
const mobile={width:384,step:106,node:72,port:102,end:242,process:268}
type GraphProps={rows:Endpoint[];open:(e:Endpoint)=>void}
type Row={endpoint:Endpoint;origins:Source[];y:number}

// Keep each source within easy reach of its ports even on large nodes.
// All blocks share one transform and searchable data, with no pagination.
function Block({rows,small,open}:GraphProps&{small:boolean}){
  const g=small?mobile:desktop
  const lines:Row[]=rows.map((endpoint,i)=>({endpoint,origins:origins(endpoint),y:(i+.5)*g.step}))
  const clusters=sources.map(s=>({...s,ports:lines.filter(line=>line.origins.includes(s.id))})).filter(s=>s.ports.length)
  const height=Math.max(rows.length*g.step,clusters.length*74)
  const offset=(height-rows.length*g.step)/2
  for(const row of lines)row.y+=offset
  let previous=-37
  const hubs=clusters.map((s,i)=>{
    const middle=(s.ports[0].y+s.ports.at(-1)!.y)/2
    previous=Math.min(height-37-(clusters.length-i-1)*74,Math.max(previous+74,middle))
    return {...s,y:previous}
  })
  return <div className="net-block" style={{height}}>
    <svg width={g.width} height={height} aria-hidden="true" className="net-wires">
      {hubs.map(hub=><g key={hub.id} className={'net-'+hub.id}>
        {hub.ports.map(({endpoint:e,origins,y})=>{
          const end=y+(origins.length===1?0:origins[0]===hub.id?-10:10)
          const bend=(g.port-g.node)*.55
          const active=hub.id==='blocked'||hub.id==='unknown'?0:e.traffic?.[hub.id]
          return <g key={endpointKey(e)} className={active?'net-observed':undefined}>
            <path d={`M${g.node} ${hub.y} C${g.node+bend} ${hub.y} ${g.port-bend} ${end} ${g.port} ${end}`}/>
            <circle cx={g.port} cy={end} r={active?4:2.5}/>
          </g>
        })}
      </g>)}
      {lines.map(({endpoint:e,y})=><g key={endpointKey(e)} className={count(e)?'has-flow':'no-flow'}>
        <path d={`M${g.end} ${y} H${g.process}`}/>
        <circle cx={g.process} cy={y} r={3}/>
      </g>)}
    </svg>
    {hubs.map(({id,name,icon:Icon,note,y})=><div key={id} className={'net-hub net-'+id} style={{top:y,width:g.node-12}}>
      <i><Icon/></i><span><b>{name}</b>{!small&&<small>{note}</small>}</span>
    </div>)}
    {lines.map(({endpoint:e,origins,y})=>{
      const t=e.traffic,flows=count(e)
      const speed=t?.download!=null||t?.upload!=null
      const amount=(rate?:number,total?:number)=>speed?(rate==null?'—':bytes(rate)+'/s'):bytes(total)
      const Icon=e.namespace||e.forward?Box:Cpu
      return <div key={endpointKey(e)} className={'net-path net-'+origins[0]} style={{top:y,left:g.port,right:12}}>
        <button type="button" className="net-port" onClick={()=>open(e)} style={{width:g.end-g.port}}
          aria-label={`查看 ${e.port}/${e.protocol.toUpperCase()} · ${binding(e)} · ${exposure(e)}`}>
          <span className="net-socket">
            <strong className="mono">{e.port}</strong><small>{e.protocol.toUpperCase()}</small>
            {!small&&<span className="truncate">{exposure(e)}</span>}
          </span>
          <span className="mono truncate">{binding(e)}{e.dual?' · 双栈':''}</span>
          <span className="net-source-note truncate">{e.forward?'DNAT → '+(e.forward==='multiple'?'多个目标':e.forward):
            small?exposure(e):e.namespace?'NS '+e.namespace:e.sources?.length?e.sources.join(' · '):
              e.external==='limited'||e.internal==='limited'?'部分来源放行':undefined}</span>
        </button>
        {!small&&<div className={cx('net-flow',!!flows&&'active')}>
          <div className="inline"><Activity/>{flows==null?'流量未知':flows+(e.protocol==='tcp'?' 个连接':' 条流')}</div>
          <div className="net-bytes"><ArrowDown/>{amount(t?.download,t?.received)}<ArrowUp/>{amount(t?.upload,t?.sent)}</div>
        </div>}
        <button type="button" className="net-process" onClick={()=>open(e)} style={{width:g.width-g.process-12}}
          aria-label={ownerName(e)+' · '+e.port+' 进程详情'}>
          {!small&&<i><Icon/></i>}
          <span className="min-zero">
            <b className="mono truncate">{ownerName(e)}</b>
            <span className="mono truncate">{e.owners.length?'PID '+e.owners[0].pid+(e.owners.length>1?' +'+(e.owners.length-1):''):'—'}</span>
            {small&&<span className="net-small-flow">{flows==null?'流量未知':flows+' 活跃流'}</span>}
          </span>
          {!small&&<ChevronRight/>}
        </button>
      </div>
    })}
  </div>
}

const Diagram=memo(function Diagram({rows,small,open}:GraphProps&{small:boolean}){
  const g=small?mobile:desktop
  const blocks=[]
  for(let i=0;i<rows.length;i+=8){
    blocks.push(<Block key={i} small={small} rows={rows.slice(i,i+8)} open={open}/>)
  }
  return <>
    <div className="net-head">
      <span style={{left:small?16:12}}>访问来源</span>
      <span style={{left:g.port}}>端口与绑定</span>
      {!small&&<span style={{left:(g.end+g.process)/2-24}}>活跃流量</span>}
      <span style={{left:g.process}}>监听进程</span>
    </div>
    {blocks}
  </>
})

export default function Topology({rows,open}:GraphProps){
  const viewport=useRef<HTMLDivElement>(null)
  const canvas=useRef<HTMLDivElement>(null)
  const pz=useRef<PanzoomObject|null>(null)
  const [small,setSmall]=useState(false)
  const [scale,setScale]=useState(1)
  const drag=useRef({x:0,y:0,moved:false})
  const width=small?mobile.width:desktop.width
  function frame(all=false){
    const view=viewport.current,board=canvas.current,pan=pz.current
    if(!view||!board||!pan)return
    const w=view.clientWidth,h=view.clientHeight,bw=board.offsetWidth,bh=board.offsetHeight
    const target=Math.min(1.15,(w-12)/bw,all?(h-12)/bh:1.15)
    // The library uses the centre of an HTML element as transform origin.
    const s=Math.max(.0005,target)
    pan.setOptions({minScale:Math.min(.2,s),startScale:s,startX:(w-bw)/(2*s),startY:(Math.max(h,bh*s+12)-bh)/(2*s)})
    pan.reset({animate:false})
  }
  useLayoutEffect(()=>{
    const view=viewport.current!,board=canvas.current!
    const pan=Panzoom(board,{canvas:true,step:.24,minScale:.08,maxScale:3,cursor:'grab',excludeClass:'panzoom-exclude'})
    pz.current=pan
    const sync=()=>setScale(pan.getScale())
    const wheel=(ev:WheelEvent)=>pan.zoomWithWheel(ev)
    board.addEventListener('panzoomzoom',sync)
    board.addEventListener('panzoomreset',sync)
    view.addEventListener('wheel',wheel,{passive:false})
    const observer=new ResizeObserver(()=>{setSmall(view.clientWidth<710);frame()})
    observer.observe(view)
    observer.observe(board)
    return ()=>{
      observer.disconnect()
      board.removeEventListener('panzoomzoom',sync)
      board.removeEventListener('panzoomreset',sync)
      view.removeEventListener('wheel',wheel)
      pan.destroy()
      pan.resetStyle()
      pz.current=null
    }
  },[])
  function zoom(factor:number){
    const rect=viewport.current!.getBoundingClientRect()
    const pan=pz.current!
    pan.zoomToPoint(pan.getScale()*factor,{clientX:rect.left+rect.width/2,clientY:rect.top+rect.height/2})
  }
  function keys(ev:KeyboardEvent){
    const arrows:Record<string,[number,number]>={ArrowLeft:[88,0],ArrowRight:[-88,0],ArrowUp:[0,88],ArrowDown:[0,-88]}
    const pan=pz.current!
    if(ev.metaKey||ev.altKey||ev.ctrlKey)return
    if(ev.key==='+'||ev.key==='=')zoom(1.25)
    else if(ev.key==='-')zoom(.8)
    else if(ev.key==='0'||ev.key==='Home')frame()
    else if(Object.hasOwn(arrows,ev.key)){
      const [x,y]=arrows[ev.key]
      pan.pan(x/pan.getScale(),y/pan.getScale(),{relative:true})
    }else return
    ev.preventDefault()
  }
  return <div className="net-diagram">
    <div className="net-viewport" ref={viewport} tabIndex={0} role="region" aria-label="网络拓扑图" onKeyDown={keys}
      onPointerDownCapture={ev=>{drag.current={x:ev.clientX,y:ev.clientY,moved:false}}}
      onPointerMove={ev=>{if(ev.buttons&&Math.hypot(ev.clientX-drag.current.x,ev.clientY-drag.current.y)>5)drag.current.moved=true}}
      onClickCapture={ev=>{if(ev.detail&&drag.current.moved)ev.stopPropagation()}}
      onFocus={ev=>{
        const view=ev.currentTarget,pan=pz.current
        if(!pan||ev.target===view)return
        view.scrollTop=view.scrollLeft=0
        const rect=ev.target.getBoundingClientRect(),box=view.getBoundingClientRect()
        const dx=rect.left<box.left||rect.right>box.right?box.left+box.width/2-rect.left-rect.width/2:0
        const dy=rect.top<box.top||rect.bottom>box.bottom?box.top+box.height/2-rect.top-rect.height/2:0
        if(dx||dy)pan.pan(dx/pan.getScale(),dy/pan.getScale(),{relative:true})
      }}>
      <div className={cx('net-canvas',small&&'narrow')} ref={canvas} style={{width}}>
        <Diagram rows={rows} small={small} open={open}/>
      </div>
    </div>
    <div className="net-controls">
      <span className="inline small muted"><Waypoints/>{rows.length} 个端点</span>
      <span className="small muted hide-mobile">亮线表示有活跃流 · 拖动或按方向键平移 · 滚轮或 ± 缩放</span>
      <div role="group" aria-label="图形操作">
        <IconButton size="sm" label="缩小拓扑" icon={Minus} onClick={()=>zoom(.8)}/>
        <output>{scale<.01?'<1':Math.round(scale*100)}%</output>
        <IconButton size="sm" label="放大拓扑" icon={Plus} onClick={()=>zoom(1.25)}/>
        <IconButton size="sm" label="适应全图" icon={Maximize} onClick={()=>frame(true)}/>
        <IconButton size="sm" label="重置视图" icon={RotateCcw} onClick={()=>frame()}/>
      </div>
    </div>
  </div>
}
