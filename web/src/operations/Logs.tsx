import { memo, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import { ArrowDownToLine, ArrowUpToLine, Download, FileClock, Filter, Pause, Play, WrapText, X } from 'lucide-react'
import { cx, dateTime, download } from '../format'
import { useWorkspace } from '../workspace'
import { Button, CardHeading, CopyButton, Empty, IconButton, Modal, SearchBox, Select, TextInput } from '../ui'
import { Result, ToolHeader, useRemote, type Target } from './shared'

type Line={at?:string;priority:number;source:string;pid:string;message:string}
const levels=['紧急','警报','严重','错误','警告','注意','信息','调试']
function prefix(line:Line) {
  return line.priority>=0?line.source+(line.pid?'['+line.pid+']':''):''
}
function fullText(line:Line) {
  return [line.at,prefix(line),line.message].filter(Boolean).join(' ')
}
function highlight(text:string,q:string) {
  if(!q)return text
  const i=text.toLowerCase().indexOf(q)
  if(i<0)return text
  return <>{text.slice(0,i)}<mark>{text.slice(i,i+q.length)}</mark>{text.slice(i+q.length)}</>
}

const Row=memo(function Row({line,keyword,onClick}:{line:Line;keyword:string;onClick:(line:Line)=>void}) {
  return <button className="log-row mono" onClick={()=>onClick(line)}>
    {line.at&&<time dateTime={line.at}>{dateTime(line.at,true).slice(5)}</time>}
    {line.priority>=0&&<span className={'log-level p'+line.priority}>{levels[line.priority]||line.priority}</span>}
    {line.priority>=0&&<b>{highlight(prefix(line),keyword)}</b>}
    <span className="log-msg">{highlight(line.message,keyword)}</span>
  </button>
})
export default function Logs({node}:Target) {
  const {location}=useWorkspace()
  const [source,setSource]=useState('journal')
  const [windowSize,setWindowSize]=useState('1h')
  const [limit,setLimit]=useState('200')
  const [priority,setPriority]=useState('7')
  const [unit,setUnit]=useState(location.target||'')
  const [unitDraft,setUnitDraft]=useState('')
  const [editUnit,setEditUnit]=useState(false)
  const [search,setSearch]=useState('')
  const [live,setLive]=useState(false)
  const [wrap,setWrap]=useState(true)
  const [detail,setDetail]=useState<Line|null>(null)
  const box=useRef<HTMLDivElement>(null)
  const last=useRef(true)
  const journal=source==='journal'||source==='kernel'
  const keyword=useDeferredValue(search.trim().toLowerCase())
  const params=new URLSearchParams({source,limit,priority,window:windowSize,unit:source==='journal'?unit:''})
  const query=useRemote<Line[]>(node,'logs?'+params.toString(),live?8000:0)
  const rows=useMemo(()=>(query.data||[]).filter(line=>!keyword||fullText(line).toLowerCase().includes(keyword)),[query.data,keyword])
  useEffect(()=>{
    if(box.current&&last.current)box.current.scrollTop=box.current.scrollHeight
  },[rows])
  useEffect(()=>{if(query.error)setLive(false)},[query.error])
  function move(end:boolean) {
    last.current=end
    if(box.current)box.current.scrollTop=end?box.current.scrollHeight:0
  }
  return <>
    <ToolHeader node={node} query={query} noTerminal>
      <Button icon={live?Pause:Play} variant={live?'soft':'default'} onClick={()=>{setLive(!live);if(!live)move(true)}}>{live?'暂停跟踪':'每 8 秒跟踪'}</Button>
      <Button icon={Download} disabled={!rows.length} onClick={()=>{
        download(new Blob([rows.map(fullText).join('\n')+'\n'],{type:'text/plain;charset=utf-8'}),'portal-'+source+'-'+Date.now()+'.log')
      }}>导出筛选结果</Button>
    </ToolHeader>
    <section className="card log-panel">
      <div className="tools-row">
        <Select label="日志来源" value={source} onChange={v=>{setSource(v);last.current=true}} choices={[['journal','Journal'],['kernel','内核日志'],['auth','认证日志文件'],['system','系统日志文件']]}/>
        {journal&&<>
          <Select label="时间范围" value={windowSize} onChange={setWindowSize} choices={[['15m','近 15 分钟'],['1h','近 1 小时'],['6h','近 6 小时'],['24h','近 24 小时'],['7d','近 7 天']]}/>
          <Select label="优先级" value={priority} onChange={setPriority} choices={[['7','全部级别'],['6','信息及以上'],['5','注意及以上'],['4','警告及以上'],['3','错误及以上'],['2','严重及以上'],['1','警报及以上'],['0','仅紧急']]}/>
        </>}
        <Select label="行数" value={limit} onChange={setLimit} choices={['50','100','200','500','1000'].map(n=>[n,'最近 '+n+' 条'])}/>
        {source==='journal'&&<Button icon={Filter} onClick={()=>{setUnitDraft(unit);setEditUnit(true)}}>服务筛选</Button>}
        {source==='journal'&&unit&&<button className="filter-token" onClick={()=>setUnit('')}><span className="truncate">{unit}</span><X/></button>}
      </div>
      <div className="log-controls">
        <SearchBox value={search} onChange={setSearch} placeholder="在结果中查找"/>
        <span className="small muted">{rows.length} 条</span>
        {live&&<span className="status status-online"><i/>跟踪中</span>}
        <div className="grow"/>
        <div className="right-actions">
          <IconButton icon={WrapText} size="sm" label="自动换行" aria-pressed={wrap} className={wrap?'accent':''} onClick={()=>setWrap(!wrap)}/>
          <IconButton icon={ArrowUpToLine} size="sm" label="到最早" onClick={()=>move(false)}/>
          <IconButton icon={ArrowDownToLine} size="sm" label="到最新" onClick={()=>move(true)}/>
        </div>
      </div>
      <Result query={query}>{()=>!rows.length?<Empty icon={FileClock} title="没有匹配的日志" note="尝试扩大时间范围、调整级别或清除筛选。"/>:
        <div className={cx('log-scroll',!wrap&&'nowrap')} ref={box} onScroll={e=>{
          const el=e.currentTarget
          last.current=el.scrollHeight-el.scrollTop-el.clientHeight<35
        }}>
          {rows.map((line,i)=><Row line={line} keyword={keyword} key={(line.at||'')+i} onClick={setDetail}/>)}
        </div>
      }</Result>
    </section>
    <p className="ops-caption">{journal?'时间显示为浏览器本地时间，导出使用 UTC。':'按原始日志文件时间显示。'}导出的日志可能含有敏感信息，请妥善保管。</p>
    {editUnit&&<Modal title="按 systemd 服务筛选" onClose={()=>setEditUnit(false)}>
      <form className="form-stack" onSubmit={e=>{e.preventDefault();const name=unitDraft.trim();setUnit(!name||name.endsWith('.service')?name:name+'.service');setEditUnit(false)}}>
        <TextInput autoFocus value={unitDraft} onChange={e=>setUnitDraft(e.target.value)} placeholder="如 nginx.service，留空显示全部服务" maxLength={254}/>
        <div className="right-actions"><Button type="submit" variant="primary">应用筛选</Button></div>
      </form>
    </Modal>}
    {detail&&<Modal title="日志详情" wide onClose={()=>setDetail(null)}>
      <CardHeading title={<span className="small wrap-text">{dateTime(detail.at,true)} · {prefix(detail)||detail.source}</span>}><CopyButton text={fullText(detail)}/></CardHeading>
      <pre className="raw-block">{detail.message}</pre>
    </Modal>}
  </>
}

