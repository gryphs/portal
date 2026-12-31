import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react'
import { Pie, PieChart, Tooltip } from 'recharts'
import { ArrowUp, ChevronRight, CircleStop, File, Folder, FolderOpen, HardDrive, History, LoaderCircle, RefreshCw, ScanSearch, Search } from 'lucide-react'
import { message, serverNow } from '../api'
import { basename, bytes, clock, cx, dirname, percent } from '../format'
import { useHostDetails } from '../nodes/history'
import { MountTable } from '../nodes/MountTable'
import { LiteralPath, Button, CardHeading, CopyButton, Empty, ErrorState, Field, Loading, Notice, SearchBox, Segments, Select, TextInput } from '../ui'
import { useWorkspace } from '../workspace'
import { ToolHeader, usePages, type Target } from './shared'
import { canScan, directoryPath } from './files/model'
import { matches, type Completed, type DiskItem, type DiskSession, type Scan } from './diskSession'
import './disk.css'

type ChartItem=DiskItem&{name:string;fill:string}
const colors=['#728cff','#40c9ab','#ac89ff','#53bcdf','#eba857','#e280a3','#7ab7ff','#b3cd73','#687594']
const maxShown=7

function makeChart(report:Completed,usage:boolean) {
  const values:ChartItem[]=report.items.slice(0,maxShown).map((v,i)=>({...v,name:basename(v.path),fill:colors[i]}))
  const other=report.other+report.items.slice(maxShown).reduce((sum,v)=>sum+v.bytes,0)
  if(usage&&report.direct) values.push({name:'本级文件与元数据',path:'',bytes:report.direct,fill:colors[maxShown]})
  if(other) values.push({name:usage?'其他目录':'其他文件',path:'',bytes:other,fill:colors[maxShown+1]})
  return values.filter(v=>v.bytes>0)
}
function Breakdown({report,inspect,available}: {report:Completed;inspect:(path:string)=>void;available:(path:string)=>boolean}){
  const usage=report.kind==='usage'
  const chart=useMemo(()=>makeChart(report,usage),[report,usage])
  const enabled=(v:ChartItem)=>!!v.path&&(!usage||available(v.path))
  const [selected,setSelected]=useState<ChartItem|null>(null)
  return <section className="card breakdown">
    <CardHeading title={usage?'目录占用分布':'大文件大小分布'}/>
    <div className="pie-box">
      <PieChart width={228} height={228}>
        <Pie data={chart} dataKey="bytes" nameKey="name" cx="50%" cy="50%" innerRadius={75} outerRadius={103} stroke="var(--surface)"
          startAngle={90} endAngle={-270} paddingAngle={chart.length===1?0:1.2} isAnimationActive={false}
          onMouseEnter={(_,i)=>setSelected(chart[i])} onMouseLeave={()=>setSelected(null)}
          onClick={(_,i)=>{if(enabled(chart[i]))inspect(chart[i].path)}}/>
        <Tooltip cursor={false} content={()=>null}/>
      </PieChart>
      <div className="pie-label">
        <b>{bytes(selected?.bytes??report.total)}</b><span className="truncate">{selected?<LiteralPath value={selected.name}/>:usage?'实际占用':'匹配文件总大小'}</span>
      </div>
    </div>
    <div className="breakdown-legend">
      {chart.map((v,i)=><button key={i} title={v.path||v.name} className={cx('row',selected===v&&'hover')}
        onMouseEnter={()=>setSelected(v)} onMouseLeave={()=>setSelected(null)} onFocus={()=>setSelected(v)} onBlur={()=>setSelected(null)}
        aria-disabled={!enabled(v)} onClick={()=>enabled(v)&&inspect(v.path)}>
        <span className="dot" style={{color:v.fill}}/><span className="truncate"><LiteralPath value={v.name}/></span><b>{percent(v.bytes/report.total*100)}</b>
      </button>)}
    </div>
  </section>
}

function ScanResult({node,report,run,available}:Target&{report:Completed;run:(scan:Scan)=>void;available:(path:string)=>boolean}){
  const {go}=useWorkspace()
  const {kind}=report
  const usage=kind==='usage'
  const [q,setQ]=useState('')
  const entries=report.items.filter(v=>v.path.toLowerCase().includes(q.trim().toLowerCase()))
  const {items,reset,pagination}=usePages(entries,12)
  const inspect=(path:string)=>usage?run({kind,path,minMiB:report.minMiB}):go('files',node,dirname(path))
  return <>
    {report.partial&&<Notice tone="warning">部分路径无权读取或已变化，当前统计不完整。</Notice>}
    <div className="disk-report">
      {report.total>0&&<Breakdown report={report} inspect={inspect} available={available}/>}
      <section className="card scan-list">
        <CardHeading title={<>{usage?'一级目录':'大文件'} <span className="count">{report.count}</span></>}>
          <SearchBox value={q} onChange={v=>{reset();setQ(v)}} placeholder="搜索当前结果"/>
        </CardHeading>
        <div className="row scan-path">
          {report.path!=='/'&&<Button size="sm" icon={ArrowUp} variant="ghost" disabled={!available(dirname(report.path))} onClick={()=>run({kind,path:dirname(report.path),minMiB:report.minMiB})}>上级</Button>}
          <span className="mono truncate grow" title={report.path}><LiteralPath value={report.path}/></span>
          <CopyButton text={report.path}/>
          <Button size="sm" icon={FolderOpen} onClick={()=>go('files',node,report.path)}>打开目录</Button>
        </div>
        {!items.length?<Empty icon={usage?Folder:File} title={q?'未找到匹配结果':usage?'没有子目录':'没有符合条件的大文件'}/>:<>
          <div className="table-wrap">
            <table className="data-table disk-table">
              <thead><tr><th>{usage?'目录':'文件路径'}</th><th className="align-right">{usage?'实际占用':'逻辑大小'}</th><th/></tr></thead>
              <tbody>{items.map(entry=><tr key={entry.path}>
                <td><button className="entry-name" title={entry.path} disabled={usage&&!available(entry.path)} onClick={()=>inspect(entry.path)}>
                  {usage?<Folder/>:<File/>}<span className="truncate"><LiteralPath value={usage?basename(entry.path):entry.path}/></span>
                </button></td>
                <td className="align-right"><span>{bytes(entry.bytes)}</span>
                  <span className="relative-bar"><i style={{width:Math.min(100,entry.bytes/Math.max(1,report.items[0].bytes)*100)+'%'}}/></span>
                </td>
                <td><div className="right-actions">
                  <CopyButton text={entry.path}/>
                  <Button size="sm" variant="ghost" disabled={usage&&!available(entry.path)} onClick={()=>inspect(entry.path)}>{usage?'下钻':'所在目录'}<ChevronRight/></Button>
                </div></td>
              </tr>)}</tbody>
            </table>
          </div>
          {pagination}
        </>}
        <p className="ops-caption">完成于 {clock(report.checked)}。{usage?'统计已分配的磁盘空间，包含当前目录的文件与元数据。':'按逻辑大小筛选 ≥ '+report.minMiB+' MiB 的文件，稀疏文件实际占用可能更小。'}{report.count>100&&'列表仅展示最大的 100 项。'}</p>
      </section>
    </div>
  </>
}

export default function Disk({node}:Target){
  const {disks}=useWorkspace()
  const details=useHostDetails(node)
  const session=disks.forNode(node)
  const state=useSyncExternalStore(session.subscribe,session.get)
  useEffect(()=>{
    if(!session.get().results)void session.load()
    else session.expire()
    const onVisible=()=>{if(!document.hidden)session.expire()}
    document.addEventListener('visibilitychange',onVisible)
    return ()=>document.removeEventListener('visibilitychange',onVisible)
  },[session])
  return <>
    <ToolHeader node={node} query={details} refreshLabel="刷新分区"/>
    {!state.results?state.error?<ErrorState error={state.error} retry={session.load}/>:<Loading label="正在恢复分析会话"/>:
      <Scanner node={node} session={session} results={state.results} details={details}/>}
  </>
}

function Scanner({node,session,results,details}:Target&{session:DiskSession;results:Completed[];details:ReturnType<typeof useHostDetails>}){
  const {location}=useWorkspace()
  const {pending,error,retryAt,expired}=session.get()
  const [form,setForm]=useState(()=>{
    const initial=location.target?{path:location.target,kind:'usage' as const,minMiB:0}:
      results.find(r=>r.checked===history.state?.diskResult)??pending??results.find(r=>r.checked===session.last)??results.at(-1)
    return {
      path:initial?.path??'/',kind:initial?.kind??'usage',
      limit:String(initial?.minMiB||results.filter(r=>r.kind==='large').at(-1)?.minMiB||100),
    }
  })
  const {path,kind,limit}=form
  const container=useRef<HTMLDivElement>(null)
  const scan:Scan={path:directoryPath(path),kind,minMiB:kind==='usage'?0:Number(limit)}
  const valid=canScan(scan.path)
  const expires=results[0]?.expires
  const current=results.find(r=>matches(r,scan))
  const choices:[string,string][]=results.map(r=>[r.checked,(r.kind==='usage'?'目录占用':'大文件 ≥ '+r.minMiB+' MiB')+' · '+r.path])
  if(!current)choices.unshift(['','查看已缓存结果'])
  function edit(update:Partial<typeof form>){
    session.clearError()
    setForm(previous=>({...previous,...update}))
  }
  function select(target:Scan){
    edit({path:target.path,kind:target.kind,...(target.kind==='large'?{limit:String(target.minMiB)}:{})})
  }
  // Store only the completion timestamp in browser history. The path and
  // report are resolved against the current authorized session on return.
  useEffect(()=>{
    if(!current)return
    session.last=current.checked
    history.replaceState({diskResult:current.checked},'')
  },[current,session])
  useEffect(()=>{
    function back(){
      const target=results.find(r=>r.checked===history.state?.diskResult)
      if(target)select(target)
    }
    window.addEventListener('popstate',back)
    return ()=>window.removeEventListener('popstate',back)
  },[results,session])
  function run(target:Scan,refresh=false){
    if(pending||!canScan(target.path))return
    const cached=expires&&Date.parse(expires)>serverNow()&&results.some(r=>matches(r,target))
    if(retryAt&&(!cached||refresh))return
    if(current&&!matches(target,current))history.pushState(null,'')
    select(target)
    container.current?.scrollIntoView({block:'start',behavior:'smooth'})
    if(!cached||refresh)void session.scan(target,refresh)
  }
  const available=(p:string)=>canScan(p)&&(!retryAt||results.some(r=>matches(r,{...scan,path:p})))
  return <div className="stack">
    <section ref={container} className="card scanner">
      <CardHeading title={<span className="inline"><HardDrive/> 空间分析</span>}>
        <Segments label="分析模式" value={kind} onChange={kind=>{if(!pending)edit({kind})}} options={[['usage','目录占用'],['large','查找大文件']]}/>
      </CardHeading>
      <form className="card-body" onSubmit={e=>{e.preventDefault();run(scan)}}>
        <div className="scan-form">
          <Field label="扫描目录" className="grow">
            <TextInput className="mono" icon={Folder} value={path} disabled={!!pending} aria-invalid={!valid} spellCheck={false} onChange={e=>edit({path:e.target.value})} required placeholder="/var"/>
          </Field>
          {kind==='large'&&<Field label="最小大小 (MiB)"><TextInput type="number" disabled={!!pending} min={1} max={1048576} value={limit} required onChange={e=>edit({limit:e.target.value})}/></Field>}
          {pending?<Button icon={CircleStop} variant="danger" onClick={session.cancel}>取消扫描</Button>:
            current?<Button icon={RefreshCw} disabled={!!retryAt} onClick={()=>run(scan,true)}>刷新会话</Button>:
            <Button icon={ScanSearch} type="submit" variant="primary" disabled={!!retryAt||!valid}>开始扫描</Button>}
        </div>
        {!valid&&<Notice tone="warning">请填写规范的绝对路径，避开 /proc、/sys 和 /dev。</Notice>}
        <p className="ops-caption">{current?'刷新会话将重扫当前目录，成功后清除本节点的其他分析结果。':'只扫描当前文件系统，跳过其他挂载点。扫描以低优先级运行，最多约 1 分钟。大型目录可能增加节点磁盘负载。'}</p>
      </form>
      {expires&&<div className="disk-session tools-row">
        <span className="inline small"><History/>已缓存 {results.length} 项</span>
        <Select label="会话结果" disabled={!!pending} value={current?.checked??''} onChange={id=>{
          const target=results.find(r=>r.checked===id)
          if(target)run({kind:target.kind,path:target.path,minMiB:target.minMiB})
        }} choices={choices}/>
        <span className="small muted">会话有效至 {clock(expires)}（30 分钟）</span>
      </div>}
    </section>
    {pending&&<div className="card scan-pending" role="status">
      <LoaderCircle className="spin"/><span className="wrap-text">正在扫描 <LiteralPath value={pending.path}/>，切换页面后仍会继续。</span>
    </div>}
    {!!error&&<Notice tone="error">{message(error)}</Notice>}
    {!!retryAt&&<Notice tone="warning">扫描请求已限流，请在 {clock(new Date(retryAt).toISOString())} 后手动重试。{current&&'下方保留上次扫描结果。'}</Notice>}
    {expired&&!pending&&<Notice>分析会话已过期，请重新开始扫描。</Notice>}
    {!pending&&current&&<ScanResult key={current.checked} node={node} report={current} run={run} available={available}/>}
    {!pending&&!current&&!error&&!retryAt&&!details.data?.state.current&&<section className="card">
      <Empty icon={Search} title="选择扫描范围" note="输入绝对路径后开始分析，或等待节点采集完成后从分区列表选择。"/>
    </section>}
    {details.isPending?<Loading/>:details.error?<ErrorState error={details.error} retry={details.refetch}/>:details.data?.state.current&&
      <MountTable node={node} mounts={details.data.state.current.mounts} onInspect={p=>{
        if(pending)return
        edit({path:p});container.current?.scrollIntoView({block:'start'});container.current?.querySelector('input')?.focus()
      }}/>}
  </div>
}
