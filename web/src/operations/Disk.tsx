import { useEffect, useMemo, useRef, useState } from 'react'
import { Pie, PieChart, Tooltip } from 'recharts'
import { ArrowUp, ChevronRight, CircleStop, File, Folder, FolderOpen, HardDrive, LoaderCircle, ScanSearch, Search } from 'lucide-react'
import { APIError, message, nodePost } from '../api'
import { basename, bytes, clock, cx, dirname, percent } from '../format'
import { useHostDetails } from '../nodes/history'
import { MountTable } from '../nodes/MountTable'
import { LiteralPath, Button, CardHeading, CopyButton, Empty, ErrorState, Field, Loading, Notice, SearchBox, Segments, TextInput } from '../ui'
import { useWorkspace } from '../workspace'
import { ToolHeader, usePages, type Target } from './shared'
import { canScan, directoryPath } from './files/model'
import './disk.css'

type Kind='usage'|'large'
type Item={path:string;bytes:number}
type Report={path:string;items:Item[];count:number;total:number;direct:number;other:number;partial:boolean}
type ChartItem=Item&{name:string;fill:string}
type Scan={kind:Kind;path:string;minMiB:number}
type Completed=Scan&{report:Report;checked:string}
const colors=['#728cff','#40c9ab','#ac89ff','#53bcdf','#eba857','#e280a3','#7ab7ff','#b3cd73','#687594']
const maxShown=7

function makeChart(report:Report,usage:boolean) {
  const values:ChartItem[]=report.items.slice(0,maxShown).map((v,i)=>({...v,name:basename(v.path),fill:colors[i]}))
  const other=report.other+report.items.slice(maxShown).reduce((sum,v)=>sum+v.bytes,0)
  if(usage&&report.direct) values.push({name:'本级文件与元数据',path:'',bytes:report.direct,fill:colors[maxShown]})
  if(other) values.push({name:usage?'其他目录':'其他文件',path:'',bytes:other,fill:colors[maxShown+1]})
  return values.filter(v=>v.bytes>0)
}
function Breakdown({scan,inspect}: {scan:Completed;inspect?: (path:string)=>void}){
  const usage=scan.kind==='usage'
  const {report}=scan
  const chart=useMemo(()=>makeChart(report,usage),[report,usage])
  const enabled=(v:ChartItem)=>!!inspect&&!!v.path&&(!usage||canScan(v.path))
  const [selected,setSelected]=useState<ChartItem|null>(null)
  return <section className="card breakdown">
    <CardHeading title={usage?'目录占用分布':'大文件大小分布'}/>
    <div className="pie-box">
      <PieChart width={228} height={228}>
        <Pie data={chart} dataKey="bytes" nameKey="name" cx="50%" cy="50%" innerRadius={75} outerRadius={103} stroke="var(--surface)"
          startAngle={90} endAngle={-270} paddingAngle={chart.length===1?0:1.2} isAnimationActive={false}
          onMouseEnter={(_,i)=>setSelected(chart[i])} onMouseLeave={()=>setSelected(null)}
          onClick={(_,i)=>{if(enabled(chart[i]))inspect?.(chart[i].path)}}/>
        <Tooltip cursor={false} content={()=>null}/>
      </PieChart>
      <div className="pie-label">
        <b>{bytes(selected?.bytes??report.total)}</b><span className="truncate">{selected?<LiteralPath value={selected.name}/>:usage?'实际占用':'匹配文件总大小'}</span>
      </div>
    </div>
    <div className="breakdown-legend">
      {chart.map((v,i)=><button key={i} title={v.path||v.name} className={cx('row',selected===v&&'hover')}
        onMouseEnter={()=>setSelected(v)} onMouseLeave={()=>setSelected(null)} onFocus={()=>setSelected(v)} onBlur={()=>setSelected(null)}
        aria-disabled={!enabled(v)} onClick={()=>enabled(v)&&inspect?.(v.path)}>
        <span className="dot" style={{color:v.fill}}/><span className="truncate"><LiteralPath value={v.name}/></span><b>{percent(v.bytes/report.total*100)}</b>
      </button>)}
    </div>
  </section>
}

function ScanResult({node,scan,run}:Target&{scan:Completed;run?:(scan:Scan)=>void}){
  const {go}=useWorkspace()
  const {report,kind}=scan
  const usage=kind==='usage'
  const [q,setQ]=useState('')
  const entries=report.items.filter(v=>v.path.toLowerCase().includes(q.trim().toLowerCase()))
  const {items,reset,pagination}=usePages(entries,12)
  const inspect=usage&&!run?undefined:(path:string)=>usage?run?.({kind,path,minMiB:scan.minMiB}):go('files',node,dirname(path))
  return <>
    {report.partial&&<Notice tone="warning">部分路径无权读取或已变化，当前统计不完整。</Notice>}
    <div className="disk-report">
      {report.total>0&&<Breakdown scan={scan} inspect={inspect}/>}
      <section className="card scan-list">
        <CardHeading title={<>{usage?'一级目录':'大文件'} <span className="count">{report.count}</span></>}>
          <SearchBox value={q} onChange={v=>{reset();setQ(v)}} placeholder="搜索当前结果"/>
        </CardHeading>
        <div className="row scan-path">
          {scan.path!=='/'&&<Button size="sm" icon={ArrowUp} variant="ghost" disabled={!run} onClick={()=>run?.({kind,path:dirname(scan.path),minMiB:scan.minMiB})}>上级</Button>}
          <span className="mono truncate grow" title={scan.path}><LiteralPath value={scan.path}/></span>
          <CopyButton text={scan.path}/>
          <Button size="sm" icon={FolderOpen} onClick={()=>go('files',node,scan.path)}>打开目录</Button>
        </div>
        {!items.length?<Empty icon={usage?Folder:File} title={q?'未找到匹配结果':usage?'没有子目录':'没有符合条件的大文件'}/>:<>
          <div className="table-wrap">
            <table className="data-table disk-table">
              <thead><tr><th>{usage?'目录':'文件路径'}</th><th className="align-right">{usage?'实际占用':'逻辑大小'}</th><th/></tr></thead>
              <tbody>{items.map(entry=><tr key={entry.path}>
                <td><button className="entry-name" title={entry.path} disabled={!inspect||usage&&!canScan(entry.path)} onClick={()=>inspect?.(entry.path)}>
                  {usage?<Folder/>:<File/>}<span className="truncate"><LiteralPath value={usage?basename(entry.path):entry.path}/></span>
                </button></td>
                <td className="align-right"><span>{bytes(entry.bytes)}</span>
                  <span className="relative-bar"><i style={{width:Math.min(100,entry.bytes/Math.max(1,report.items[0].bytes)*100)+'%'}}/></span>
                </td>
                <td><div className="right-actions">
                  <CopyButton text={entry.path}/>
                  <Button size="sm" variant="ghost" disabled={!inspect||usage&&!canScan(entry.path)} onClick={()=>inspect?.(entry.path)}>{usage?'下钻':'所在目录'}<ChevronRight/></Button>
                </div></td>
              </tr>)}</tbody>
            </table>
          </div>
          {pagination}
        </>}
        <p className="ops-caption">完成于 {clock(scan.checked)}。{usage?'统计已分配的磁盘空间，包含当前目录的文件与元数据。':'按逻辑大小筛选 ≥ '+scan.minMiB+' MiB 的文件，稀疏文件实际占用可能更小。'}{report.count>100&&'列表仅展示最大的 100 项。'}</p>
      </section>
    </div>
  </>
}

export default function Disk({node}:Target){
  const {location}=useWorkspace()
  const details=useHostDetails(node)
  const [path,setPath]=useState(location.target||'/')
  const [kind,setKind]=useState<Kind>('usage')
  const [limit,setLimit]=useState('100')
  const [pending,setPending]=useState<Scan|null>(null)
  const [result,setResult]=useState<Completed|null>(null)
  const [error,setError]=useState('')
  const [retryAt,setRetryAt]=useState(0)
  const controller=useRef<AbortController|null>(null)
  const container=useRef<HTMLDivElement>(null)
  useEffect(()=>()=>{controller.current?.abort()},[])
  useEffect(()=>{
    if(!retryAt)return
    const timer=setTimeout(()=>setRetryAt(0),Math.max(0,retryAt-Date.now()))
    return ()=>clearTimeout(timer)
  },[retryAt])
  async function run(scan:Scan){
    if(controller.current||retryAt||!canScan(scan.path))return
    const c=new AbortController()
    controller.current=c
    setPath(scan.path);setKind(scan.kind);setPending(scan);setError('');setResult(null)
    container.current?.scrollIntoView({block:'start',behavior:'smooth'})
    try{
      const report=await nodePost<Report>(node,'disk',scan,c.signal)
      if(!c.signal.aborted)setResult({...scan,report,checked:new Date().toISOString()})
    }catch(err){
      if(c.signal.aborted)return
      if(err instanceof APIError&&err.retryAfter){
        setRetryAt(Date.now()+err.retryAfter*1000)
        if(result?.path===scan.path&&result.kind===scan.kind&&result.minMiB===scan.minMiB)setResult(result)
      }else setError(message(err))
    }finally{
      if(controller.current===c){setPending(null);controller.current=null}
    }
  }
  function changeKind(k:Kind) {if(!pending&&k!==kind){setKind(k);setError('');setResult(null)}}
  const scanPath=directoryPath(path)
  const valid=canScan(scanPath)
  return <>
    <ToolHeader node={node} query={details}/>
    <div className="stack">
      <section ref={container} className="card scanner">
        <CardHeading title={<span className="inline"><HardDrive/> 空间分析</span>}>
          <Segments label="分析模式" value={kind} onChange={changeKind} options={[['usage','目录占用'],['large','查找大文件']]}/>
        </CardHeading>
        <form className="card-body" onSubmit={e=>{e.preventDefault();void run({kind,path:scanPath,minMiB:kind==='usage'?0:Number(limit)})}}>
          <div className="scan-form">
            <Field label="扫描目录" className="grow">
              <TextInput className="mono" icon={Folder} value={path} disabled={!!pending} aria-invalid={!valid} spellCheck={false} onChange={e=>setPath(e.target.value)} required placeholder="/var"/>
            </Field>
            {kind==='large'&&<Field label="最小大小 (MiB)"><TextInput type="number" disabled={!!pending} min={1} max={1048576} value={limit} required onChange={e=>setLimit(e.target.value)}/></Field>}
            {pending?<Button icon={CircleStop} variant="danger" onClick={()=>controller.current?.abort()}>取消扫描</Button>:
              <Button icon={ScanSearch} type="submit" variant="primary" disabled={!!retryAt||!valid}>开始扫描</Button>}
          </div>
          {!valid&&<Notice tone="warning">请填写规范的绝对路径，避开 /proc、/sys 和 /dev。</Notice>}
          <p className="ops-caption">只扫描当前文件系统，跳过其他挂载点。扫描以低优先级运行，最多约 1 分钟。大型目录可能增加节点磁盘负载。</p>
        </form>
      </section>
      {pending&&<div className="card scan-pending">
        <LoaderCircle className="spin"/><span className="wrap-text">正在扫描 <LiteralPath value={pending.path}/></span>
      </div>}
      {error&&<Notice tone="error">{error}</Notice>}
      {!!retryAt&&<Notice tone="warning">扫描请求已限流，请在 {clock(new Date(retryAt).toISOString())} 后手动重试。{result&&'下方保留上次扫描结果。'}</Notice>}
      {result&&<ScanResult node={node} scan={result} run={retryAt?undefined:run}/>}
      {!pending&&!result&&!error&&!retryAt&&!details.data?.state.current&&<section className="card">
        <Empty icon={Search} title="选择扫描范围" note="输入绝对路径后开始分析，或等待节点采集完成后从分区列表选择。"/>
      </section>}
      {details.isPending?<Loading/>:details.error?<ErrorState error={details.error} retry={details.refetch}/>:details.data?.state.current&&
        <MountTable node={node} mounts={details.data.state.current.mounts} onInspect={p=>{
          if(pending)return
          setResult(null);setPath(p);setError('');container.current?.scrollIntoView({block:'start'});container.current?.querySelector('input')?.focus()
        }}/>}
    </div>
  </>
}

