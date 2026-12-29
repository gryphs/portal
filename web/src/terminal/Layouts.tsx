import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { TabNode, WorkspaceNode } from 'react-resizable-panels'
import { ArrowRight, Check, LayoutPanelLeft, Plus, Save, SquareTerminal, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api, message, post, queries, remove } from '../api'
import { connection, cx } from '../format'
import { canManage, type Host } from '../model'
import { Actions, Button, Empty, ErrorState, IconButton, Loading, Modal, Notice, TextInput, useConfirm } from '../ui'
import { useWorkspace } from '../workspace'
import type { Target } from './engine'

interface Ref {host:string; revision:number}
interface Panel {
  axis?:'horizontal'|'vertical'
  children?:Panel[]
  size?:number
  tabs?:Ref[]
  selected?:number
}
interface Layout {id:string; name:string; root:Panel|null}
type Node = WorkspaceNode<Target>

function capture(node:Node):Panel {
  const size=typeof node.size==='number'?node.size:node.size?.endsWith('%')?parseFloat(node.size):undefined
  if(node.type==='split')return {axis:node.orientation,children:node.children.map(capture),size}
  return {size,selected:Math.max(node.tabs.findIndex(t=>t.id===node.selectedId),0),tabs:node.tabs.map(t=>({host:t.data.id,revision:t.data.revision}))}
}

function refs(node:Panel|null):Ref[] {
  return node?.tabs||node?.children?.flatMap(refs)||[]
}

function preset(node:Panel,resolve:(ref:Ref)=>Host|undefined):Node{
  const id=crypto.randomUUID()
  const size=node.size
  if(node.axis&&node.children) return {type:'split',id,size,orientation:node.axis,children:node.children.map(c=>preset(c,resolve))}
  const tabs:TabNode<Target>[]=(node.tabs||[]).map(ref=>{
    const current=resolve(ref)
    if (!current) throw new Error('节点配置已变化，请刷新节点列表')
    const {id,name,address,port,user,revision,fingerprint}=current
    return {id:crypto.randomUUID(),title:name,data:{id,name,address,port,user,revision,fingerprint}}
  })
  return {type:'tabset',id,size,tabs,selectedId:tabs[node.selected||0]?.id}
}

function Diagram({node}:{node:Panel}){
  if(node.axis&&node.children)return <span className={cx('layout-split',node.axis)} style={{flex:node.size||1}}>
    {node.children.map((c,i)=><Diagram key={i} node={c}/>)}
  </span>
  return <span className="layout-box" style={{flex:node.size||1}}>
    <span>{node.tabs?.map((_,i)=><i key={i} className={i===(node.selected||0)?'active':''}/>)}</span>
  </span>
}

interface Props {
  current: Node
  close:()=>void
  restore:(node:Node,append:boolean)=>void
}

export function Layouts({current,close,restore}:Props){
  const {hosts,me}=useWorkspace()
  const [name,setName]=useState('')
  const [pending,setPending]=useState('')
  const [error,setError]=useState('')
  const [selected,setSelected]=useState('')
  const confirm=useConfirm()
  const key=['workspaces',me.profile.id]
  const layouts=useQuery({queryKey:key,queryFn:({signal})=>api<Layout[]>('workspaces',{signal}),staleTime:0})
  const list=layouts.data||[]
  const active=list.find(l=>l.id===selected)||list[0]
  const snapshot=capture(current)
  const items=refs(snapshot)
  const resolve=(ref:Ref)=>hosts.find(h=>h.id===ref.host&&h.revision===ref.revision&&!h.disabled&&canManage(me.profile,h.id))
  const tabs=refs(active?.root)
  const valid=!!active?.root&&!!tabs.length&&tabs.every(resolve)
  const allowed=items.length>0&&items.length<=8&&items.every(t=>items.filter(s=>s.host===t.host).length<=4&&resolve(t))
  const duplicate=list.some(l=>l.name.toLowerCase()===name.trim().toLowerCase())
  async function save(){
    if(!name.trim()||pending||!allowed||duplicate)return
    setPending('save');setError('')
    try{
      const data=await post<Layout>('workspaces',{name:name.trim(),root:snapshot})
      setName('')
      setSelected(data.id)
      await queries.invalidateQueries({queryKey:key})
      toast.success('工作区已保存')
    } catch (e){setError(message(e))}
    finally {setPending('')}
  }
  async function erase(item:Layout){
    if (!await confirm({title:'删除已保存的工作区？',description:<>移除 <b>{item.name}</b> 的保存记录。当前已打开的连接会保留。</>,danger:true,confirm:'删除工作区'}))return
    setPending(item.id);setError('')
    try{
      await remove('workspaces/'+item.id)
      await queries.invalidateQueries({queryKey:key})
      toast.success('已移除工作区')
    }catch(e){setError(message(e))}finally{setPending('')}
  }
  async function apply(append:boolean){
    if(!valid||!active?.root||pending)return
    const replace=!!items.length&&!append
    if(replace&&!await confirm({title:'切换整个工作区？',description:<>将断开当前 <b>{items.length}</b> 个标签，打开 <b>{active.name}</b> 的 {tabs.length} 个新会话。未保存的工作可能丢失。</>,danger:true,confirm:'断开并切换'}))return
    try {
      restore(preset(active.root,resolve),append)
      close()
    } catch(e){setError(message(e))}
  }
  return <Modal title="SSH 工作区" description="保存常用节点和分屏方式。再次打开时建立新连接，终端内容与命令不会保存或回放。" onClose={close} locked={!!pending} className="layouts-dialog">
    {!!items.length&&<form className="layout-save" onSubmit={e=>{e.preventDefault();void save()}}>
      <div className="layout-diagram" aria-hidden="true"><Diagram node={snapshot}/></div>
      <div className="grow min-zero">
        <b>当前布局 <span className="muted small"> · {items.length} 个标签</span></b>
        <div className="inline">
          <TextInput value={name} onChange={e=>{setName(e.target.value);setError('')}} maxLength={36} placeholder="工作区名称" aria-label="工作区名称" required autoComplete="off"/>
          <Button size="sm" type="submit" icon={Save} busy={pending==='save'} disabled={!name.trim()||!allowed||duplicate||list.length>=12}>保存布局</Button>
        </div>
      </div>
    </form>}
    {!!items.length&&!allowed&&<Notice tone="warning">请确认节点仍有效。每个工作区最多 8 个标签，同一节点最多 4 个。</Notice>}
    {duplicate&&<Notice tone="warning">该名称已存在，请更换名称。</Notice>}
    <div className="row layout-list-label"><b>已保存</b><span>{list.length} / 12</span></div>
    {layouts.isPending?<Loading/>:layouts.error?<ErrorState error={layouts.error} retry={layouts.refetch}/>:
      !list.length?<Empty icon={LayoutPanelLeft} title="还没有工作区" note={items.length?'为当前布局命名并保存，方便在其他设备使用。':'打开一个或多个终端后，可在这里保存布局。'}/>:
      <div className="layout-options">
        {list.map(item=><div key={item.id} className={cx('layout-option',active?.id===item.id&&'selected')}>
          <button type="button" onClick={()=>{setSelected(item.id);setError('')}} aria-pressed={active?.id===item.id}>
            <span className="layout-diagram">{item.root?<Diagram node={item.root}/>:<LayoutPanelLeft/>}</span>
            <span className="grow min-zero"><b className="truncate">{item.name}</b>
              <small>{item.root?refs(item.root).length+' 个 SSH 标签':'节点已变化或无权访问'}</small>
            </span>
            {active?.id===item.id&&<Check className="accent"/>}
          </button>
          <IconButton icon={Trash2} label={'删除工作区 '+item.name} size="sm" onClick={()=>void erase(item)} busy={pending===item.id}/>
        </div>)}
      </div>}
    {valid?<div className="layout-preview">
        {tabs.map((t,i)=>{
          const host=resolve(t)!
          return <div className="row" key={i}>
            <span className="inline min-zero"><SquareTerminal/><b className="truncate">{host.name}</b></span>
            <span className="mono truncate">{connection(host)}</span>
          </div>
        })}
      </div>:active&&<Notice tone="warning">节点已移除、配置已变更或访问受限。请核对后重新连接并保存布局。</Notice>}
    {error&&<Notice tone="error">{error}</Notice>}
    <Actions>
      <Button onClick={close}>关闭</Button>
      {!!active&&!!items.length&&<Button icon={Plus} disabled={!valid||!!pending||tabs.length+items.length>16} onClick={()=>void apply(true)}>追加标签</Button>}
      {!!active&&<Button icon={ArrowRight} variant="primary" disabled={!valid||!!pending} onClick={()=>void apply(false)}>{items.length?'切换工作区':'打开工作区'}</Button>}
    </Actions>
  </Modal>
}
