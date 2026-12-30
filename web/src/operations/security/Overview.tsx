import { useState } from 'react'
import { Activity as Pulse, ArrowUpRight, Clock3, Crosshair, Pause, Play, ShieldAlert, ShieldCheck, ShieldQuestion, TimerReset } from 'lucide-react'
import { clock, cx, dateTime } from '../../format'
import { IconButton } from '../../ui'
import { type Activity, type Assessment, type Plane, type PlaneID, type Probe, failure, levelLabel, planes } from './data'

const headline = { high:'发现高风险线索', review:'有线索待复核', clear:'未发现异常', unknown:'部分检查待确认' }

function Radar({data,stale}:{data?:Assessment;stale:boolean}) {
  const Shield=!data||stale||data.level==='unknown'?ShieldQuestion:data.level==='clear'?ShieldCheck:ShieldAlert
  const levels=data?.planes.map(p=>p.level)??Object.keys(planes).map(()=>'unknown')
  return <div className="probe-radar" aria-hidden="true">
    <div className="probe-sweep"/>
    <svg viewBox="0 0 180 180" fill="none" stroke="currentColor">
      <path d="M90 1v178M1 90h178" strokeDasharray="2 4" opacity=".5"/>
      <circle cx="90" cy="90" r="85" strokeDasharray="1 5" strokeWidth="4" opacity=".55"/>
      <circle cx="90" cy="90" r="67" opacity=".34"/>
      <circle cx="90" cy="90" r="47" strokeDasharray="3 5" opacity=".65"/>
      <circle cx="90" cy="90" r="34" fill="currentColor" fillOpacity=".08" strokeOpacity=".4"/>
      <g transform="rotate(-90 90 90)">
        {levels.map((level,i)=><g key={i} data-level={stale?'unknown':level} transform={'rotate('+(i*72)+' 90 90)'}>
          <circle className="probe-arc" cx="90" cy="90" r="76" pathLength="360" strokeDasharray="63 297" strokeDashoffset="-4.5"/>
          <g transform="rotate(36 90 90)"><circle className="probe-node" cx="157" cy="90" r="3.2"/></g>
        </g>)}
      </g>
    </svg>
    <Shield/>
  </div>
}

export function FirstProbe({state,busy}:{state:Probe;busy:boolean}){
  const waiting=busy||!state.reason||state.reason==='pending'
  return <section className={cx('probe-hero','probe-first',busy?'probing':'probe-old')} aria-label="安全态势">
    <div className="probe-summary">
      <Radar stale/>
      <div className="probe-verdict">
        <div className="probe-eyebrow"><Crosshair/> 安全态势 <span>/</span> <span>只读 · 每 {state.intervalSeconds/60} 分钟</span></div>
        <h2 role="status">{waiting?'等待首次安全探测':'尚无可用的安全评估'}</h2>
        <p>{waiting?'完成首轮探测后，会在此显示各平面的检查结果。':failure[state.reason!]||'本轮无法完成探测，请稍后重试'}</p>
        {state.next&&<p>下次计划 {dateTime(state.next,true)}</p>}
      </div>
    </div>
  </section>
}

function AuthChart({ssh,partial,open}:{ssh?:Activity;partial:boolean;open:()=>void}) {
  const [hover,setHover]=useState<number>()
  const max=Math.max(1,...(ssh?.minutes||[]).map(b=>b.failed+b.accepted))
  const point=hover===undefined?undefined:ssh?.minutes[hover]
  return <div className="probe-chart">
    <div className="row">
      <h3 className="inline"><Pulse/> SSH 认证 <small>近 15 分钟{partial&&' · 部分记录'}</small></h3>
      {ssh&&<button className="link" onClick={open}>查看记录<ArrowUpRight/></button>}
    </div>
    {!ssh?<div className="probe-no-auth">无法核验登录记录，请查看检查覆盖情况。</div>:<>
      <div className="probe-legend">
        <span><i/>成功 <b>{ssh.accepted}</b></span>
        <span><i/>失败 <b>{ssh.failed}</b></span>
        {point&&hover!==undefined&&<span className="probe-hover">{15-hover} 分钟前 · 成功 {point.accepted} / 失败 {point.failed}</span>}
      </div>
      <div className="probe-bars" role="img" aria-label={'近 15 分钟，SSH 认证成功 '+ssh.accepted+' 次，失败 '+ssh.failed+' 次，按分钟分布'}
        onPointerLeave={()=>setHover(undefined)}>
        {ssh.minutes.map((b,i)=><div key={i} onPointerEnter={()=>setHover(i)} className={hover===i?'hovered':''}>
          <i style={{height:b.failed/max*100+'%'}}/>
          <i style={{height:b.accepted/max*100+'%'}}/>
        </div>)}
      </div>
      <div className="probe-axis mono"><span>−15 min</span><span>−10</span><span>−5</span><span>{clock(ssh.until)}</span></div>
    </>}
  </div>
}

export function Overview({data,state,stale,busy,onLogins,showCoverage}:{
  data:Assessment;state:Probe;stale:boolean;busy:boolean;onLogins:()=>void;showCoverage:()=>void
}){
  const [paused,setPaused]=useState(false)
  const note=state.history.at(-1)
  return <section className={cx('probe-hero',busy&&'probing',paused&&'motion-off',stale&&'probe-old')} aria-label="安全态势">
    <div className="probe-summary">
      <Radar data={data} stale={stale}/>
      <div className="probe-verdict">
        <div className="probe-eyebrow"><Crosshair/> {stale?'上次结果':'安全态势'} <span>/</span> <span className="mono">5 PLANES</span></div>
        <h2 aria-live="polite">{stale?'结果已过期':headline[data.level]}</h2>
        <div className="probe-kpis">
          <div><b data-level={data.high?'high':undefined}>{data.high||(!data.complete?'—':0)}</b>高风险</div>
          <div><b data-level={data.review?'review':undefined}>{data.review||(!data.complete?'—':0)}</b>需关注</div>
          <button onClick={showCoverage} aria-label="查看检查覆盖情况"><b>{data.complete}<small> / {data.total}</small></b>完整检查<ArrowUpRight/></button>
        </div>
      </div>
    </div>
    <AuthChart ssh={data.ssh} partial={data.planes.find(p=>p.id==='ssh')?.checks.find(c=>c.id==='logins')?.status==='partial'} open={onLogins}/>
    <div className="probe-schedule">
      <span className={cx('probe-indicator',stale&&'old')}><i className="dot"/>{busy?'正在探测':state.next?'自动巡检':'等待节点'}</span>
      <span>只读 · 每 {state.intervalSeconds/60} 分钟</span>
      <span><Clock3/>最近结果 <time dateTime={data.at} title={dateTime(data.at,true)}>{dateTime(data.at,true).slice(5)}</time></span>
      {state.next&&!busy&&<span><TimerReset/>下次计划 <time dateTime={state.next}>{clock(state.next)}</time></span>}
      {note&&!note.reason&&<span className="probe-elapsed">耗时 {note.durationMs||'<1'} ms</span>}
      <IconButton label={paused?'播放动效':'暂停动效'} icon={paused?Play:Pause} size="sm" onClick={()=>setPaused(!paused)}/>
    </div>
  </section>
}

function tileNote(p:Plane){
  const description:Record<PlaneID,string>={ssh:'认证与策略',service:'服务与自启动',system:'线程与计划任务',identity:'账号与权限',network:'监听与端口'}
  return description[p.id]
}

export function PlaneTiles({items,selected,select,stale}:{items:Plane[];selected?:PlaneID;select:(id:PlaneID)=>void;stale:boolean}){
  return <div className="probe-planes" role="group" aria-label="按安全平面筛选">
    {items.map(p=>{
      const {icon:Icon,label}=planes[p.id]
      const level=stale?'unknown':p.level
      return <button key={p.id} className="probe-tile" data-level={level} aria-pressed={selected===p.id}
        aria-controls="probe-findings" onClick={event=>{
          select(p.id)
          const results=document.getElementById('probe-findings')
          if(results&&results.getBoundingClientRect().top>window.innerHeight-180)event.currentTarget.scrollIntoView({block:'start'})
        }}>
        <span className="plane-icon"><Icon/></span>
        <strong>{label}</strong>
        <span className="plane-level"><i className="dot"/>{stale?'已过期':levelLabel[level]}</span>
        <span className="plane-note">{tileNote(p)}</span>
        <span className="plane-count">{p.level==='unknown'?p.complete+'/'+p.total+' 已查':p.high+p.review+' 条线索'}</span>
        <span className="plane-steps" aria-hidden="true">{p.checks.map(c=><i key={c.id} className={c.status}/>)}</span>
      </button>
    })}
  </div>
}
