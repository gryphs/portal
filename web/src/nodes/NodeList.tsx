import { lazy, Suspense, useMemo, useState } from 'react'
import { toast } from 'sonner'
import {
  ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, Check, Copy, Ellipsis, Folder, HardDrive, KeyRound, LayoutGrid,
  List, PauseCircle, Pencil, PlayCircle, Plus, RefreshCw, Server, SquareTerminal, Star, Trash2,
} from 'lucide-react'
import { message, post, put } from '../api'
import { address, bytes, connection, cx, duration, percent, remember, setting } from '../format'
import { canManage, healthNames, reasons, type Health, type Host, type HostState } from '../model'
import { Button, CardHeading, Empty, ErrorState, Heading, IconButton, Item, Loading, Menu, MenuDivider, Meter, Notice, SearchBox, Segments, Select, Status, Tip, useConfirm } from '../ui'
import { nodeSearch, useWorkspace } from '../workspace'
import './nodes.css'

export function HostIcon({node}:{node:Host}) {
  const name=node.state.current?.os.toLowerCase() || ''
  const color=name.includes('ubuntu')?'orange':name.includes('debian')?'rose':name.includes('alma')||name.includes('rocky')?'green':name.includes('centos')?'purple':'blue'
  return <span className={cx('host-icon',color)} title={node.state.current?.os || 'Linux'}><Server/></span>
}

function useStars() {
  const {me}=useWorkspace()
  const key='stars.'+me.profile.id
  const [stars,setStars]=useState<string[]>(()=>setting(key,'').split(',').filter(Boolean))
  const toggle=(id:string)=>{
    const next=stars.includes(id)?stars.filter(v=>v!==id):[...stars,id]
    remember(key,next.join(','))
    setStars(next)
  }
  return {stars,toggle}
}

export function useRefreshHost() {
  const {refresh}=useWorkspace()
  const [pending,setPending]=useState('')
  async function check(node:Host){
    setPending(node.id)
    try{
      const data=await post<HostState>('hosts/'+node.id+'/refresh')
      if (data.status==='online') toast.success(node.name+' 连接正常')
      else toast.error(reasons[data.reason||'']||'节点连接失败')
      refresh()
    } catch (e) {toast.error(message(e))} finally {setPending('')}
  }
  return {check,pending}
}

export function NodeActions({node}:{node:Host}) {
  const {go,me,edit,removeHost,refresh}=useWorkspace()
  const confirm=useConfirm()
  const {check}=useRefreshHost()
  const admin=me.profile.role==='admin'
  const can=canManage(me.profile,node.id)
  async function suspend() {
    if(!node.disabled && !await confirm({title:'暂停节点连接？',description:`已打开的 ${node.name} 终端将断开，采集也会暂停。`,confirm:'暂停节点',danger:true}))return
    const {name,group,tags,note,user,address,port,fingerprint,revision}=node
    try {
      await put('hosts/'+node.id,{name,group,tags,note,user,address,port,fingerprint,revision,disabled:!node.disabled})
      refresh()
      toast.success(node.disabled?'已恢复节点':'已暂停节点')
    } catch(err){toast.error(message(err))}
  }
  return <Menu trigger={<Button size="sm" variant="ghost" className="icon-btn" icon={Ellipsis} aria-label={node.name+' 更多操作'}/>}>
    <Item icon={Server} onClick={()=>go('detail',node)}>节点概览</Item>
    <Item icon={Copy} onClick={async()=>{
      try{await navigator.clipboard.writeText(node.address);toast.success('已复制主机地址')}catch{toast.error('请允许写入剪贴板')}
    }}>复制主机地址</Item>
    {can&&!node.disabled&&<>
      <Item icon={RefreshCw} onClick={()=>check(node)}>重新采集</Item>
      <Item icon={Folder} onClick={()=>go('files',node)}>文件管理</Item>
      <Item icon={HardDrive} onClick={()=>go('disk',node)}>存储分析</Item>
    </>}
    {admin&&<>
      <MenuDivider/>
      <Item icon={Pencil} onClick={()=>edit(node)}>编辑节点</Item>
      <Item icon={KeyRound} onClick={()=>edit(node,true)}>更换凭据</Item>
      <Item icon={node.disabled?PlayCircle:PauseCircle} onClick={suspend}>{node.disabled?'恢复连接':'暂停节点'}</Item>
      <MenuDivider/>
      <Item danger icon={Trash2} onClick={()=>removeHost(node)}>移除节点</Item>
    </>}
  </Menu>
}

type SortBy='name'|'status'|'cpu'|'memory'|'disk'
const indicators:[SortBy,string][]=[['name','节点 / 地址'],['status','状态'],['cpu','CPU'],['memory','内存'],['disk','根分区']]
const statuses:Health[]=['blocked','offline','pending','online','disabled']
const sortValue=(h:Host,field:SortBy)=>{
  if(field==='name')return h.name.toLowerCase()
  if(field==='status')return statuses.indexOf(h.state.status)
  return h.state.current?.[field] ?? -1
}

export function GroupSelect({groups,value,onChange}:{groups:string[];value?:string;onChange:(group?:string)=>void}){
  return <Select label="分组" value={value===undefined?'':'g:'+value} onChange={v=>onChange(v===''?undefined:v.slice(2))}
    choices={[['','全部分组'],...groups.map((g):[string,string]=>['g:'+g,g||'未分组'])]}/>
}

export function NodeTable({compact=false,initialFilter='',initialGroup}:{compact?:boolean;initialFilter?:string;initialGroup?:string}) {
  const {hosts,me,go,connect}=useWorkspace()
  const {stars,toggle}=useStars()
  const [q,setQ]=useState('')
  const [group,setGroup]=useState<string|undefined>(initialGroup)
  const [health,setHealth]=useState(initialFilter)
  const [starred,setStarred]=useState(false)
  const [field,setField]=useState<SortBy>(compact?'status':'name')
  const [direction,setDirection]=useState(1)
  const [view,setView]=useState<'list'|'cards'>(!compact&&setting('hosts.layout','list')==='cards'?'cards':'list')
  const [page,setPage]=useState(0)
  const [checked,setChecked]=useState<string[]>([])
  const groups=useMemo(()=>Array.from(new Set(hosts.map(h=>h.group))).sort(),[hosts])
  const filtered=useMemo(()=>{
    const key=q.toLowerCase().trim()
    return hosts.filter(h=>(!key||nodeSearch(h).includes(key))&&(group===undefined || h.group===group)
      &&(!health||h.state.status===health||health==='issue'&&['blocked','offline'].includes(h.state.status))
      &&(!starred||stars.includes(h.id)))
      .sort((a,b)=>{
        const fav=Number(stars.includes(b.id))-Number(stars.includes(a.id))
        if(fav)return fav
        const left=sortValue(a,field),right=sortValue(b,field)
        return direction*(left<right?-1:left>right?1:0) || a.name.localeCompare(b.name,'zh-CN')
      })
  },[q,group,hosts,health,starred,field,direction,stars])
  const size=compact?6:view==='cards'?12:20
  const current=Math.min(page,Math.max(0,Math.ceil(filtered.length/size)-1))
  const rows=filtered.slice(current*size,(current+1)*size)
  function sort(next:SortBy){
    setField(next)
    setDirection(field===next?-direction:next==='name'||next==='status'?1:-1)
    setPage(0)
  }
  function changeFilter(fn:(v:string)=>void,v:string){
    fn(v)
    setPage(0)
    setChecked([])
  }
  const checkbox=(n:Host)=>me.profile.role!=='viewer'&&<input aria-label={'选择 '+n.name} type="checkbox" checked={checked.includes(n.id)}
    disabled={n.disabled||!canManage(me.profile,n.id)}
    onChange={e=>setChecked(e.target.checked?[...checked,n.id]:checked.filter(id=>id!==n.id))}/>
  const eligible=rows.filter(h=>canManage(me.profile,h.id)&&!h.disabled)
  const checkedHosts=hosts.filter(n=>checked.includes(n.id)&&!n.disabled&&canManage(me.profile,n.id))
  const actions=(n:Host)=><div className="right-actions">
    {canManage(me.profile,n.id)&&<>
      {!compact&&<IconButton label="文件管理" icon={Folder} disabled={n.disabled} size="sm" onClick={()=>go('files',n)}/>}
      <IconButton label={'连接 '+n.name} icon={SquareTerminal} size="sm" className="terminal-button" disabled={n.disabled} onClick={()=>connect(n)}/>
    </>}
    <NodeActions node={n}/>
  </div>
  const favorite=(node:Host)=><button type="button" className={cx('favorite',stars.includes(node.id)&&'starred')} onClick={()=>toggle(node.id)}
    aria-label={(stars.includes(node.id)?'取消收藏 ':'收藏 ')+node.name} aria-pressed={stars.includes(node.id)}><Star/></button>
  const label=(n:Host)=><button type="button" className="host-label" onClick={()=>go('detail',n)}>
    <HostIcon node={n}/><span><b className="truncate">{n.name}</b><small className="mono truncate">{address(n)}</small></span>
  </button>
  return <section className={cx('node-table', (compact||view==='list')&&'card')}>
    {compact?<CardHeading title={<>节点状态 <span className="count">{group===undefined?hosts.length:hosts.filter(n=>n.group===group).length}</span></>}>
      <SearchBox value={q} onChange={v=>changeFilter(setQ,v)} placeholder="搜索节点"/>
      <button className="link" onClick={()=>go('hosts',undefined,undefined,group)}>{group===undefined?'全部节点':'查看分组'} <ArrowRight/></button>
    </CardHeading>:<div className="node-filters">
      <SearchBox value={q} onChange={v=>changeFilter(setQ,v)} placeholder="搜索名称、IP 或标签"/>
      <GroupSelect groups={groups} value={group} onChange={value=>{setGroup(value);setPage(0);setChecked([])}}/>
      <Select label="状态" value={health} onChange={v=>changeFilter(setHealth,v)} choices={[['','全部状态'],['issue','需处理'],...statuses.map((s):[string,string]=>[s,healthNames[s]])]}/>
      <IconButton label="只看收藏" icon={Star} aria-pressed={starred} className={cx('star-filter',starred&&'starred')} onClick={()=>{setStarred(!starred);setPage(0);setChecked([])}}/>
      <div className="grow"/>
      <Segments<'list'|'cards'> label="布局" value={view} options={[['list',<List aria-label="列表"/>],['cards',<LayoutGrid aria-label="卡片"/>]]}
        onChange={v=>{setView(v);remember('hosts.layout',v);setChecked([]);setPage(0)}}/>
    </div>}
    {!compact&&!!checkedHosts.length&&<BatchOpen hosts={checkedHosts} clear={()=>setChecked([])}/>}
    {!filtered.length?<Empty icon={Server} title="没有匹配的节点" note="尝试其他关键词或清除筛选条件。">
      <Button onClick={()=>{setQ('');setGroup(undefined);setHealth('');setStarred(false)}}>清除筛选</Button>
    </Empty>:view==='list'?<div className="table-wrap">
      <table className={cx('data-table hosts-table',compact&&'compact')}>
        <thead><tr>
          {!compact&&me.profile.role!=='viewer'&&<th className="select-col"><input type="checkbox" aria-label="选择本页可连接节点"
            checked={!!eligible.length&&eligible.every(h=>checked.includes(h.id))} disabled={!eligible.length}
            onChange={e=>setChecked(e.target.checked?eligible.map(h=>h.id):[])}/></th>}
          {indicators.map(([key,name])=>{
            const Icon=field===key?direction===1?ArrowUp:ArrowDown:ArrowUpDown
            return <th key={key} className={'col-'+key} aria-sort={field===key?(direction===1?'ascending':'descending'):'none'}><button className="sort-link" onClick={()=>sort(key)}>{name}<Icon/></button></th>
          })}
          {!compact&&<th className="col-group">分组</th>}<th className="align-right">操作</th>
        </tr></thead>
        <tbody>{rows.map(n=>{
          const m=n.state.status==='online'?n.state.current:undefined
          const reason=reasons[n.state.reason||'']
          return <tr key={n.id}>
            {!compact&&me.profile.role!=='viewer'&&<td className="select-col">{checkbox(n)}</td>}
            <td className="col-name"><div className="inline">{!compact&&favorite(n)}{label(n)}</div></td>
            <td className="col-status"><Tip label={reason||n.state.current?.os||healthNames[n.state.status]}><span tabIndex={0}><Status status={n.state.status}/></span></Tip></td>
            <td className="col-cpu" data-label="CPU"><Meter value={m?.cpu} color="var(--blue)"/></td>
            <td className="col-memory" data-label="内存"><Meter value={m?.memory} color="var(--purple)"/></td>
            <td className="col-disk" data-label="根分区"><Meter value={m?.root.total?m.disk:undefined} color="var(--aqua)"/></td>
            {!compact&&<td className="col-group"><span className="group-label truncate">{n.group||'未分组'}</span></td>}
            <td>{actions(n)}</td>
          </tr>
        })}</tbody>
      </table>
    </div>:<div className="host-grid">
      {rows.map(n=>{
        const m=n.state.status==='online'?n.state.current:undefined
        return <article className="card node-card" key={n.id}>
          <div className="row">{checkbox(n)}{label(n)}<div className="grow"/>{favorite(n)}</div>
          <div className="row small muted"><Status status={n.state.status}/><span className="truncate">{n.group||'未分组'}</span></div>
          <div className="mini-metrics">
            <div><span>CPU</span><Meter value={m?.cpu}/></div>
            <div><span>内存</span><Meter value={m?.memory} color="var(--purple)"/></div>
            <div><span>根分区</span><Meter value={m?.root.total?m.disk:undefined} color="var(--aqua)"/></div>
          </div>
          <div className="node-facts">{m?<>{m.cores} 核 · {bytes(m.ram.total)} · 运行 {duration(m.uptime)}</>:reasons[n.state.reason||'']||healthNames[n.state.status]}</div>
          <div className="row"><span className="truncate small muted">{n.tags.join(' · ') || n.state.current?.os || 'Linux'}</span>{actions(n)}</div>
        </article>
      })}
    </div>}
    {!!filtered.length&&(!compact||filtered.length>size)&&<div className="pagination">
      <span>{current*size+1}–{Math.min(filtered.length,(current+1)*size)} / {filtered.length} 个节点</span>
      <div className="inline">
        <Button size="sm" disabled={current===0} onClick={()=>setPage(current-1)}>上一页</Button>
        <Button size="sm" disabled={(current+1)*size>=filtered.length} onClick={()=>setPage(current+1)}>下一页</Button>
      </div>
    </div>}
  </section>
}

function BatchOpen({hosts,clear}:{hosts:Host[];clear:()=>void}){
  const {openMany}=useWorkspace()
  return <div className="batch-open">
    <span className="inline"><Check/>已选 {hosts.length} 个节点</span>
    <div className="grow"/>
    {hosts.length>4&&<span className="small muted">一次最多 4 个</span>}
    <Button size="sm" icon={SquareTerminal} variant="soft" disabled={hosts.length>4} onClick={()=>{openMany(hosts);clear()}}>多标签连接</Button>
    <Button size="sm" variant="ghost" onClick={clear}>取消选择</Button>
  </div>
}

const CredentialReport=lazy(()=>import('./CredentialReport'))

export function NodeList() {
  const [check,setCheck]=useState(false)
  const {hosts,me,edit,refresh,location,hostsError,loading,refreshing}=useWorkspace()
  const online=hosts.filter(n=>n.state.status==='online').length
  return <>
    <Heading title="节点管理" note={`共 ${hosts.length} 个节点 · ${online} 个在线`}>
      {me.profile.role==='admin'&&!!hosts.length&&<Button icon={KeyRound} onClick={()=>setCheck(true)}>凭据盘点</Button>}
      <Button icon={RefreshCw} busy={refreshing} onClick={refresh}>刷新</Button>
      {me.profile.role==='admin'&&<Button icon={Plus} variant="primary" onClick={()=>edit()}>添加节点</Button>}
    </Heading>
    {check&&me.profile.role==='admin'&&<Suspense fallback={<Loading/>}><CredentialReport close={()=>setCheck(false)}/></Suspense>}
    {loading?<Loading/>:hostsError?<ErrorState error={hostsError} retry={refresh}/>:hosts.length?<NodeTable key={JSON.stringify([location.target,location.group])} initialFilter={location.target} initialGroup={location.group}/>:<Welcome/>}
  </>
}

export function Welcome(){
  const {me,edit,go}=useWorkspace()
  return <div className="card onboarding">
    <div className="welcome-visual" aria-hidden="true">
      <div className="visual-ring"><div/><div/></div>
      <span><Server/></span><span><SquareTerminal/></span><span><HardDrive/></span>
    </div>
    <h2>{me.profile.role==='admin'?'连接第一台 Linux 服务器':'尚未分配节点'}</h2>
    <p>{me.profile.role==='admin'?'通过 SSH 接入，无需在远程服务器安装软件。连接后即可查看资源趋势、打开终端和管理文件。':'请联系平台管理员分配节点。你可以先前往平台设置，完成两步验证。'}</p>
    <div className="actions">
      {me.profile.role==='admin'&&<Button variant="primary" icon={Plus} onClick={()=>edit()}>添加节点</Button>}
      {!me.profile.mfa&&<Button icon={KeyRound} onClick={()=>go('settings')}>设置两步验证</Button>}
    </div>
  </div>
}

export function NodeInfoLine({node}:{node:Host}) {
  const s=node.state
  return <>
    <span className="inline"><Status status={s.status}/><span className="mono">{connection(node)}</span></span>
    {s.current && <span className="inline hide-mobile"> · {s.current.os} · CPU {percent(s.current.cpu)}</span>}
  </>
}
export function HostWarning({node}:{node:Host}){
  const reason=node.state.reason
  if (node.disabled) return <Notice tone="warning">该节点的远程连接已暂停。</Notice>
  if (!reason)return null
  return <Notice tone="warning">{reasons[reason]||'暂时无法访问节点'} {node.state.current && '以下为上一次成功采集的快照。'}</Notice>
}

