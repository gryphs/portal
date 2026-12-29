import { useId, useMemo, useState } from 'react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity } from 'lucide-react'
import { bytes, clock, percent } from '../format'
import { CardHeading, Empty, ErrorState, Loading, Segments } from '../ui'

export interface ChartPoint {at:string;cpu:number;memory:number;rx:number;tx:number;samples?:number}
type Display = 'usage'|'traffic'
type WindowSize = '5'|'15'|'60'
const options:Record<Display,[keyof Pick<ChartPoint,'rx'|'tx'|'cpu'|'memory'>,string,string][]>={
  usage:[['cpu','CPU','var(--blue)'],['memory','内存','var(--purple)']],
  traffic:[['rx','接收','var(--aqua)'],['tx','发送','var(--green)']],
}
interface Props {
  data?:ChartPoint[]
  now:number
  loading?:boolean
  error?:unknown
  retry:()=>void
  fleet?:boolean
}
export function Trend({data,now,loading,error,retry,fleet}:Props) {
  const [view,setView]=useState<Display>('usage')
  const [windowSize,setWindowSize]=useState<WindowSize>('15')
  const id=useId().replace(/[^a-z0-9]/gi,'')
  const sample=useMemo(()=>{
    const last=Math.max(now,data?.length?Date.parse(data.at(-1)!.at):0)
    const limit=last-Number(windowSize)*60_000
    const first=data?.length?Date.parse(data[0].at):limit
    const start=Math.max(limit,Math.min(first-5_000,last-100_000))
    const points:(Partial<ChartPoint> & {ms:number})[]=[]
    for(const p of data||[]) {
      const ms=Date.parse(p.at)
      if(ms<start) continue
      const previous=points.at(-1)
      if(previous&&ms-previous.ms>55_000) points.push({ms:previous.ms+20_000})
      points.push(p.samples===0?{ms}:{...p,ms})
    }
    const span=last-start
    const interval=span<=150_000?30_000:span<=360_000?60_000:span<=960_000?180_000:600_000
    const ticks:number[]=[]
    for(let i=Math.ceil(start/interval)*interval;i<=last;i+=interval)ticks.push(i)
    return {start,last,points,ticks,seconds:interval<60_000}
  },[data,now,windowSize])
  const showData=sample.points.some(p=>'cpu' in p)
  const traffic=view==='traffic'
  const format=(value:number)=>traffic?bytes(value)+'/s':percent(value)
  const series=options[view]
  return <section className="card trends">
    <CardHeading title={fleet?'集群趋势':'资源趋势'}>
      <Segments label="统计周期" value={windowSize} onChange={setWindowSize} options={[['5','5 分钟'],['15','15 分钟'],['60','1 小时']]}/>
    </CardHeading>
    <div className="trend-options">
      <div className="view-tabs">
        <button aria-pressed={!traffic} onClick={()=>setView('usage')}>资源使用率</button>
        <button aria-pressed={traffic} onClick={()=>setView('traffic')}>网络流量</button>
      </div>
      <div className="chart-legend">{series.map(([key,title,color])=><span className="inline" key={key}><i style={{background:color}}/>{title}</span>)}</div>
    </div>
    <div className="chart-container">
      {loading?<Loading/>:error?<ErrorState error={error} retry={retry}/>:!showData?<Empty icon={Activity} title="当前时段暂无采样" note="可切换时间范围，或等待节点完成采集。"/>:
        <ResponsiveContainer width="100%" height="100%" minWidth={0} debounce={60}>
          <AreaChart data={sample.points} margin={{top:9,right:16,left:0,bottom:0}}>
            <defs>{series.map(([key,,c])=><linearGradient key={key} id={id+key} x1={0} x2={0} y1={0} y2={1}>
              <stop offset="0%" stopColor={c} stopOpacity={.3}/><stop offset="100%" stopColor={c} stopOpacity={.01}/>
            </linearGradient>)}</defs>
            <CartesianGrid stroke="var(--line)" strokeDasharray="4 5" vertical={false}/>
            <XAxis tick={{fontSize:11,fill:'var(--muted)'}} tickMargin={10} dataKey="ms" minTickGap={36}
              type="number" domain={[sample.start,sample.last]} ticks={sample.ticks} axisLine={false} tickLine={false} tickFormatter={ms=>clock(new Date(ms).toISOString(),sample.seconds)}/>
            <YAxis tick={{fontSize:11,fill:'var(--muted)'}} allowDecimals={traffic} width={traffic?86:46} tickMargin={6} tickLine={false} axisLine={false}
              domain={[0,traffic?'auto':100]} tickFormatter={v=>traffic?bytes(Number(v),0):v+'%'} ticks={traffic?undefined:[0,25,50,75,100]}/>
            <Tooltip isAnimationActive={false} cursor={{stroke:'var(--subtle)',strokeDasharray:'4 4'}} content={({active,payload})=>{
              const p=payload?.[0]?.payload as ChartPoint | undefined
              if(!active||!p?.at)return null
              return <div className="chart-tooltip"><div className="row"><span>{clock(p.at)}</span>{p.samples!=null&&<span className="muted">{p.samples} 个节点</span>}</div>
                {series.map(([key,name,color])=><div className="row" key={key}><span className="inline"><i style={{background:color}}/>{name}</span><b>{format(p[key])}</b></div>)}</div>
            }}/>
            {series.map(([key,title,color])=><Area key={key} type="monotone" dataKey={key} name={title} stroke={color} fill={'url(#'+id+key+')'} strokeWidth={2}
              isAnimationActive={false} dot={sample.points.filter(p=>p.at).length<3?{r:3,strokeWidth:1,fill:color}:false} activeDot={{r:4,stroke:'var(--surface)',strokeWidth:2}}/>)}
          </AreaChart>
        </ResponsiveContainer>}
    </div>
    {fleet&&<p className="chart-note">{traffic?'各节点收发速率之和':'各节点使用率均值'} · 每 30 秒统计一次，仅计入有采样的节点</p>}
  </section>
}

