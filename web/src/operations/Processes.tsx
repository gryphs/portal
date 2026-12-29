import { useMemo, useState } from 'react'
import { Activity, ArrowDown, ArrowUp, ArrowUpDown, X } from 'lucide-react'
import { bytes, duration, percent } from '../format'
import { Empty, IconButton, SearchBox, Select } from '../ui'
import { useWorkspace } from '../workspace'
import { Flag, Result, ToolHeader, usePages, useRemote, type Target } from './shared'
import { ProcessDetail, statuses } from './ProcessDetail'
type Process={pid:number;user:string;cpu:number;memory:number;rss:number;age:number;state:string;name:string}
const fields:[keyof Process,string][]=[['pid','PID'],['name','进程'],['user','用户'],['cpu','CPU'],['memory','内存'],['rss','常驻内存'],['state','状态'],['age','已运行']]

export default function Processes({node}:Target){
  const {location}=useWorkspace()
  const [detail,setDetail]=useState<number>()
  const [pid,setPID]=useState(location.target||'')
  const [text,setText]=useState('')
  const [state,setState]=useState('')
  const [refresh,setRefresh]=useState('')
  const [sort,setSort]=useState<keyof Process>('cpu')
  const [dir,setDir]=useState(-1)
  const query=useRemote<Process[]>(node,'processes',detail?0:Number(refresh))
  const rows=useMemo(()=>{
    const word=text.toLowerCase().trim()
    return (query.data||[]).filter(p=>(!pid||String(p.pid)===pid)&&(!state||p.state.startsWith(state))&&
      (!word||(p.name+' '+p.pid+' '+p.user).toLowerCase().includes(word))).sort((a,b)=>{
        const x=a[sort],y=b[sort]
        return dir*(x<y?-1:x>y?1:0)||a.pid-b.pid
      })
  },[query.data,text,state,sort,dir,pid])
  const {items,reset,pagination}=usePages(rows,30)
  return <>
    <ToolHeader node={node} query={query}/>
    <section className="card process-card">
      <div className="tools-row">
        <SearchBox value={text} onChange={v=>{setText(v);reset()}} placeholder="搜索进程、PID 或用户"/>
        {!!pid&&<button type="button" className="filter-token" onClick={()=>setPID('')}>PID {pid}<X/></button>}
        <Select label="进程状态" value={state} onChange={v=>{setState(v);reset()}} choices={[['','全部状态'],...Object.entries(statuses)]}/>
        <Select label="刷新频率" value={refresh} onChange={setRefresh} choices={[['','手动刷新'],['5000','每 5 秒'],['15000','每 15 秒'],['30000','每 30 秒']]}/>
        <div className="process-sort">
          <Select label="进程排序" value={sort} choices={fields.map(([id,label])=>[id,'按 '+label])} onChange={v=>{setSort(v as keyof Process);reset()}}/>
          <IconButton label={dir===1?'切换为降序':'切换为升序'} icon={dir===1?ArrowUp:ArrowDown} onClick={()=>{setDir(-dir);reset()}}/>
        </div>
        <div className="grow"/>
        {query.data&&<span className="small muted">{rows.length} 个进程</span>}
      </div>
      <Result query={query}>{()=>!rows.length?<Empty icon={Activity} title="没有匹配的进程" note={pid?'进程可能已退出、超出前 2,000 项或受到其他条件筛选。':undefined}/>:<>
        <div className="table-wrap">
          <table className="data-table process-table">
            <thead><tr>{fields.map(([key,label])=>{
              const Icon=key!==sort?ArrowUpDown:dir===1?ArrowUp:ArrowDown
              return <th key={key} aria-sort={key!==sort?'none':dir===1?'ascending':'descending'}><button className="sort-link" onClick={()=>{
                setSort(key);setDir(sort===key?-dir:key==='pid'||key==='user'||key==='name'?1:-1);reset()
              }}>{label}<Icon/></button></th>
            })}</tr></thead>
            <tbody>{items.map(p=><tr key={p.pid}>
              <td className="muted">{p.pid}</td><td><button type="button" className="mono truncate" title={p.name} aria-label={'进程 '+p.pid+' 详情'} onClick={()=>setDetail(p.pid)}>{p.name||'PID '+p.pid}</button></td>
              <td className="muted">{p.user}</td><td className={p.cpu>=90?'danger':p.cpu>=50?'accent':''}>{percent(p.cpu)}</td>
              <td>{percent(p.memory)}</td><td>{bytes(p.rss)}</td>
              <td><Flag tone={p.state.startsWith('R')?'success':p.state.startsWith('Z')?'error':'neutral'}>{statuses[p.state[0]]} {p.state}</Flag></td>
              <td className="muted">{duration(p.age)}</td>
            </tr>)}</tbody>
          </table>
        </div>
        {pagination}
      </>}</Result>
    </section>
    {detail!==undefined&&<ProcessDetail node={node} pid={detail} close={()=>setDetail(undefined)}/>}
    <p className="ops-caption">按 ps 的生命周期平均 CPU 排序，最多采集 2,000 个进程。多核进程的 CPU 使用率可超过 100%。为保护敏感信息，隐藏命令行参数。</p>
  </>
}

