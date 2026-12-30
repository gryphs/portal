import { useMemo, useState } from 'react'
import { Ban, Boxes, CirclePlay, CircleStop, Ellipsis, FileClock, LockKeyhole, Power, RefreshCcw, RotateCw, type LucideIcon } from 'lucide-react'
import { toast } from 'sonner'
import { message, nodePost } from '../api'
import { useWorkspace } from '../workspace'
import { canInspect, enabled, ServiceDetail, states } from './ServiceDetail'
import { Button, Empty, Item, Menu, MenuDivider, SearchBox, Select, Tip, useConfirm } from '../ui'
import { Flag, Result, ToolHeader, usePages, useRemote, type Target } from './shared'

type Unit={name:string;description:string;active:string;sub:string;enabled:string;protected:boolean;manageable:boolean}
const commands={
  start:['启动',CirclePlay,'服务将立即启动。'],
  stop:['停止',CircleStop,'服务将停止运行，现有连接可能中断。'],
  restart:['重启',RotateCw,'服务将停止后重新启动，可能短暂中断业务。'],
  reload:['重载配置',RefreshCcw,'请事先检查配置。服务需要支持 reload。'],
  enable:['启用自启',Power,'服务将在系统启动时运行，当前的运行状态不变。'],
  disable:['禁用自启',Ban,'下次启动系统时将不再自动启动，当前的运行状态不变。'],
} satisfies Record<string,[string,LucideIcon,string]>
type Command=keyof typeof commands
const validForLogs=/^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]{0,245}\.service$/

export default function Services({node}:Target){
  const query=useRemote<Unit[]>(node,'services')
  const {go,location}=useWorkspace()
  const [detail,setDetail]=useState(location.target&&canInspect(location.target)?location.target:'')
  const [text,setText]=useState('')
  const [state,setState]=useState('')
  const [start,setStart]=useState('')
  const [busy,setBusy]=useState('')
  const confirm=useConfirm()
  const filtered=useMemo(()=>{
    const word=text.toLowerCase().trim()
    return (query.data||[]).filter(u=>(!state||u.active===state)&&(!start||u.enabled===start)&&
      (!word||(u.name+' '+u.description).toLowerCase().includes(word)))
  },[query.data,text,state,start])
  const {items,reset,pagination}=usePages(filtered)
  async function change(u:Unit,key:Command) {
    if(busy)return
    const [label,,detail]=commands[key]
    if(!await confirm({title:label+'服务？',description:<><p>目标节点 <strong>{node.name}</strong></p><p className="target-command mono">systemctl {key} {u.name}</p>{detail}</>,
      confirm:label,danger:['stop','restart','disable'].includes(key)}))return
    setBusy(u.name)
    try{
      await nodePost(node,'services',{action:key,name:u.name})
      toast.success(u.name+' 已完成'+label)
    } catch(err){toast.error(message(err))}
    finally{await query.refetch();setBusy('')}
  }
  return <>
    <ToolHeader node={node} query={query}/>
    <section className="card">
      <div className="tools-row">
        <SearchBox value={text} onChange={v=>{setText(v);reset()}} placeholder="搜索服务名称或说明"/>
        <Select label="运行状态" value={state} onChange={v=>{setState(v);reset()}} choices={[['','全部状态'],...['active','inactive','failed'].map((k):[string,string]=>[k,states[k]])]}/>
        <Select label="开机自启" value={start} onChange={v=>{setStart(v);reset()}} choices={[['','开机自启'],['enabled','已启用'],['disabled','已禁用'],['static','静态'],['masked','已屏蔽']]}/>
        <div className="grow"/>
        {query.data&&<span className="small muted">共 {filtered.length} 个服务</span>}
      </div>
      <Result query={query}>{()=>!filtered.length?<Empty icon={Boxes} title="没有匹配的服务"/>:<>
        <div className="table-wrap">
          <table className="data-table unit-table">
            <thead><tr><th>服务名称</th><th>运行状态</th><th>开机自启</th><th className="align-right">操作</th></tr></thead>
            <tbody>{items.map(u=>{
              const running=u.active==='active'
              const actions:Command[]=[running?'restart':'start',...(running?['reload','stop'] as const:[]),u.enabled==='enabled'?'disable':'enable']
              const logs=()=>go('logs',node,u.name)
              return <tr key={u.name}>
                <td><div className="inline">
                  {canInspect(u.name)?<button type="button" className="mono truncate" title={u.name} aria-label={u.name+' 详情'} onClick={()=>setDetail(u.name)}>{u.name}</button>:
                    <b className="mono truncate" title={u.name}>{u.name}</b>}
                  {u.protected&&<Tip label={u.manageable?'关键服务，停用和重启受保护':'系统服务仅可查看'}><span className="protected-icon" tabIndex={0}><LockKeyhole/></span></Tip>}
                </div>
                {u.description&&<small className="muted truncate" title={u.description}>{u.description}</small>}</td>
                <td><Flag dot tone={running?'success':u.active==='failed'?'error':'neutral'}>{states[u.active]||u.active}</Flag> <span className="muted small">{u.sub}</span></td>
                <td>{enabled[u.enabled]||u.enabled||'—'}</td>
                <td><div className="right-actions">
                  <Button size="sm" variant="ghost" icon={FileClock} disabled={!validForLogs.test(u.name)} onClick={logs}>日志</Button>
                  <Menu trigger={<Button className="icon-btn" icon={Ellipsis} variant="ghost" size="sm" disabled={!!busy||!u.manageable} busy={busy===u.name} aria-label={u.name+' 操作'}/>}>
                    {actions.slice(0,-1).map(key=><Item key={key} icon={commands[key][1]} disabled={u.protected&&key!=='start'} danger={key==='stop'} onClick={()=>change(u,key)}>{commands[key][0]}</Item>)}
                    <MenuDivider/>
                    {actions.slice(-1).map(key=><Item key={key} disabled={!['enabled','disabled'].includes(u.enabled)||u.protected&&key==='disable'} icon={commands[key][1]} onClick={()=>change(u,key)}>{commands[key][0]}</Item>)}
                  </Menu>
                </div></td>
              </tr>
            })}</tbody>
          </table>
        </div>
        {pagination}
      </>}</Result>
    </section>
    {detail&&<ServiceDetail node={node} initial={detail} close={()=>setDetail('')}/>}
    <p className="ops-caption"><LockKeyhole/>SSH、网络和 systemd 等关键服务受到保护。仅支持 systemd 节点。</p>
  </>
}

