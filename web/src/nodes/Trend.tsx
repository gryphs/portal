import { useId, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, Download, Maximize2 } from 'lucide-react'
import { api, nodePath } from '../api'
import { bytes, clock, dateTime, download, percent } from '../format'
import type { Host } from '../model'
import { Button, CardHeading, Empty, ErrorState, IconButton, Loading, Modal, Select } from '../ui'

export interface ChartPoint {at:string;cpu:number;memory:number;disk:number;rx:number;tx:number;samples?:number;readings?:number}
type Display = 'usage'|'traffic'|'disk'
type WindowSize = '5'|'15'|'60'|'24h'|'7d'
type Value = 'rx'|'tx'|'cpu'|'memory'|'disk'
const options:Record<Display,[Value,string,string][]>={
  usage:[['cpu','CPU','var(--blue)'],['memory','内存','var(--purple)']],
  traffic:[['rx','接收','var(--aqua)'],['tx','发送','var(--green)']],
  disk:[['disk','根分区','var(--aqua)']],
}
const periods:[WindowSize,string][]=[['5','5 分钟'],['15','15 分钟'],['60','1 小时'],['24h','24 小时'],['7d','7 天']]
interface Props {
  data?:ChartPoint[]
  now:number
  loading?:boolean
  error?:unknown
  retry:()=>void
  fleet?:boolean
  host?:Host
  group?:string
}

function samples(data:ChartPoint[]|undefined,now:number,period:WindowSize){
  const last=Math.max(now,data?.length?Date.parse(data.at(-1)!.at):0)
  const weekly=period==='7d'
  const long=weekly||period==='24h'
  const step=weekly?3600_000:300_000
  const limit=long?Math.floor(last/step)*step-(weekly?7:1)*86_400_000:last-Number(period)*60_000
  const first=data?.length?Date.parse(data[0].at):limit
  const start=long?limit:Math.max(limit,Math.min(first-5_000,last-100_000))
  const points:(Partial<ChartPoint> & {ms:number})[]=[]
  const observed:ChartPoint[]=[]
  for(const p of data||[]) {
    const ms=Date.parse(p.at)
    if(ms<start)continue
    const previous=points.at(-1)
    if(!long&&previous&&ms-previous.ms>55_000)points.push({ms:previous.ms+20_000})
    if(p.samples===0)points.push({ms})
    else{points.push({...p,ms});observed.push(p)}
  }
  const span=last-start
  const interval=weekly?86_400_000:long?10_800_000:span<=150_000?30_000:span<=360_000?60_000:span<=960_000?180_000:600_000
  const ticks:number[]=[]
  for(let i=Math.ceil(start/interval)*interval;i<=last;i+=interval)ticks.push(i)
  // Show isolated readings as dots without bridging outages.
  const isolated=new Set<number>()
  points.forEach((p,i)=>{
    if(p.at&&(!points[i-1]?.at&&!points[i+1]?.at||observed.length<3))isolated.add(i)
  })
  return {start,last,points,ticks,observed,isolated,seconds:interval<60_000}
}

function exportSamples(rows:ChartPoint[],period:WindowSize){
  const csv=['time_utc,hosts,readings,cpu_percent,memory_percent,root_percent,received_bytes_per_second,sent_bytes_per_second']
  for(const p of rows){
    csv.push([new Date(p.at).toISOString(),p.samples??1,p.readings??1,...[p.cpu,p.memory,p.disk,p.rx,p.tx].map(v=>Number(v.toFixed(3)))].join(','))
  }
  download(new Blob(['\ufeff'+csv.join('\r\n')+'\r\n'],{type:'text/csv;charset=utf-8'}),'portal-metrics-'+period+(period.endsWith('d')||period.endsWith('h')?'':'m')+'.csv')
}

export function Trend(props:Props) {
  const {fleet,host,group,now}=props
  const [view,setView]=useState<Display>('usage')
  const [period,setPeriod]=useState<WindowSize>('15')
  const [expanded,setExpanded]=useState(false)
  const id=useId().replace(/[^a-z0-9]/gi,'')
  const weekly=period==='7d'
  const long=weekly||period==='24h'
  const history=useQuery({
    queryKey:['host','rollup',host?.id,host?.revision,group,period],
    queryFn:({signal})=>{
      const params=new URLSearchParams({range:period})
      if(group!==undefined)params.set('group',group)
      return api<ChartPoint[]>((host?nodePath(host,'metrics'):'metrics')+'?'+params,{signal,revision:host?.revision})
    },
    enabled:long,
    refetchInterval:60_000,
    staleTime:45_000,
  })
  const data=long?history.data:props.data
  const loading=long?history.isPending:props.loading
  const error=long?history.error:props.error
  const retry=long?history.refetch:props.retry
  const sample=useMemo(()=>samples(data,now,period),[data,now,period])
  const showData=sample.observed.length>0
  const traffic=view==='traffic'
  const format=(value:number)=>traffic?bytes(value)+'/s':percent(value)
  const series=options[view]
  const title=fleet?'集群趋势':'资源趋势'
  const scope=host?.name??(group===undefined?'全部分组':group||'未分组')
  const cadence=weekly?'1 小时':long?'5 分钟':fleet?'30 秒':'20 秒'
  const note=(fleet?(traffic?'节点速率之和':'各节点使用率均值')+' · ':'')+(long?cadence+' 内采样均值':'约每 '+cadence+' 采样')+' · 空白区间无数据'
  const controls=<Select label="统计周期" value={period} onChange={v=>setPeriod(v as WindowSize)} choices={periods}/>
  const save=()=>exportSamples(sample.observed,period)
  const tabs=<div className="trend-options">
    <div className="view-tabs">
      <button aria-pressed={view==='usage'} onClick={()=>setView('usage')}>资源使用率</button>
      <button aria-pressed={traffic} onClick={()=>setView('traffic')}>网络流量</button>
      <button aria-pressed={view==='disk'} onClick={()=>setView('disk')}>磁盘</button>
    </div>
    <div className="chart-legend">{series.map(([key,title,color])=><span className="inline" key={key}><i style={{background:color}}/>{title}</span>)}</div>
  </div>
  function chart(large:boolean){
    const prefix=id+(large?'large':'small')
    return <div className="chart-container">
      {loading?<Loading/>:error?<ErrorState error={error} retry={retry}/>:!showData?<Empty icon={Activity} title="当前时段暂无采样" note="可切换时间范围，或等待节点完成采集。"/>:
        <ResponsiveContainer width="100%" height="100%" minWidth={0} debounce={60}>
          <AreaChart data={sample.points} margin={{top:9,right:16,left:0,bottom:0}}>
            <defs>{series.map(([key,,c])=><linearGradient key={key} id={prefix+key} x1={0} x2={0} y1={0} y2={1}>
              <stop offset="0%" stopColor={c} stopOpacity={.3}/><stop offset="100%" stopColor={c} stopOpacity={.01}/>
            </linearGradient>)}</defs>
            <CartesianGrid stroke="var(--line)" strokeDasharray="4 5" vertical={false}/>
            <XAxis tick={{fontSize:11,fill:'var(--muted)'}} tickMargin={10} dataKey="ms" minTickGap={30}
              type="number" domain={[sample.start,sample.last]} ticks={sample.ticks} axisLine={false} tickLine={false} tickFormatter={ms=>{
                const at=new Date(ms).toISOString()
                return weekly?dateTime(at).slice(0,5):clock(at,sample.seconds)
              }}/>
            <YAxis tick={{fontSize:11,fill:'var(--muted)'}} allowDecimals={traffic} width={traffic?86:46} tickMargin={6} tickLine={false} axisLine={false}
              domain={[0,traffic?'auto':100]} tickFormatter={v=>traffic?bytes(Number(v),0):v+'%'} ticks={traffic?undefined:[0,25,50,75,100]}/>
            <Tooltip isAnimationActive={false} cursor={{stroke:'var(--subtle)',strokeDasharray:'4 4'}} content={({active,payload})=>{
              const p=payload?.[0]?.payload as ChartPoint | undefined
              if(!active||!p?.at)return null
              return <div className="chart-tooltip">
                <div className="row"><span>{long?dateTime(p.at):clock(p.at)}</span>{fleet&&p.samples!=null&&<span className="muted">{p.samples} 个节点</span>}</div>
                {series.map(([key,name,color])=><div className="row" key={key}><span className="inline"><i style={{background:color}}/>{name}</span><b>{format(p[key])}</b></div>)}
                {long&&<span className="small muted">{p.readings} 次有效采样</span>}
              </div>
            }}/>
            {series.map(([key,name,color])=><Area key={key} type="monotone" dataKey={key} name={name} stroke={color} fill={'url(#'+prefix+key+')'} strokeWidth={2}
              isAnimationActive={false} dot={sample.isolated.size?({index,cx,cy})=>
                sample.isolated.has(index)?<circle key={index} cx={cx} cy={cy} fill={color} r={3}/>:<g key={index}/>:false}
              activeDot={{r:4,stroke:'var(--surface)',strokeWidth:2}}/>)}
          </AreaChart>
        </ResponsiveContainer>}
    </div>
  }
  return <section className="card trends">
    <CardHeading title={title}>
      {controls}
      <IconButton size="sm" label="导出趋势 CSV" icon={Download} disabled={!showData||!!error} onClick={save}/>
      <IconButton size="sm" label="放大趋势图" icon={Maximize2} onClick={()=>setExpanded(true)}/>
    </CardHeading>
    {tabs}
    {chart(false)}
    <p className="chart-note">{note}</p>
    {expanded&&<Modal className="trend-modal" title={title+' · '+scope} onClose={()=>setExpanded(false)}>
      <div className="trend-command">
        {tabs}
        <div className="actions">{controls}<Button size="sm" icon={Download} disabled={!showData||!!error} onClick={save}>导出 CSV</Button></div>
      </div>
      {chart(true)}
      {showData&&!error&&<div className="trend-summary">{series.map(([key,name,color])=>{
        const values=sample.observed.map(p=>p[key])
        const peak=Math.max(...values)
        const peakAt=sample.observed[values.indexOf(peak)].at
        return <article key={key}>
          <h3 style={{color}}>{name}</h3>
          <div><small>最近观测</small><b>{format(values.at(-1)!)}</b></div>
          <div><small>图中均值</small><b>{format(values.reduce((a,b)=>a+b,0)/values.length)}</b></div>
          <div><small>最高点</small><b>{format(peak)}</b></div>
          <div><small>最高点时间</small><b>{long?dateTime(peakAt):clock(peakAt)}</b></div>
        </article>
      })}</div>}
      <p className="chart-note">{note} · 导出时间为 UTC，仅含有效观测。</p>
    </Modal>}
  </section>
}
