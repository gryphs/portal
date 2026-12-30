import { useState } from 'react'
import { ArrowDown, ArrowRightLeft, ArrowUp, File, Folder, FolderOpen, Server, ShieldCheck } from 'lucide-react'
import { message } from '../../api'
import { pending } from './queue'
import { bytes, connection, dirname, join } from '../../format'
import { canManage, type Host } from '../../model'
import { LiteralPath, Actions, Button, Empty, Field, IconButton, Loading, Modal, Notice, Select, TextInput } from '../../ui'
import { useWorkspace } from '../../workspace'
import { useRemote, type Target } from '../shared'
import { useWriteApproval } from '../WriteApproval'
import { type Directory, type Entry, maxTransfer, protectedPath, validName, validPath } from './model'

function FolderPicker({node,path,choose}:{node:Host;path:string;choose:(dir:string)=>void}){
  const query=useRemote<Directory>(node,'files?path='+encodeURIComponent(path))
  const dirs=query.data?.items.filter(entry=>entry.kind==='dir')||[]
  return <section className="relay-picker">
    <div className="row">
      <IconButton icon={ArrowUp} size="sm" label="上级目录" disabled={path==='/'} onClick={()=>choose(dirname(path))}/>
      <code className="truncate grow" title={path}><LiteralPath value={path}/></code>
      <span className="muted small">{dirs.length} 个目录</span>
    </div>
    {query.isPending?<Loading/>:query.error?<Notice tone="error">{message(query.error)}</Notice>:
      !dirs.length?<p className="muted small">没有子目录，可使用当前目录。</p>:
      <div className="relay-dirs">
        {dirs.slice(0,200).map(d=><button type="button" key={d.name} onClick={()=>choose(d.path)} title={d.name}><Folder/><span className="truncate"><LiteralPath value={d.name}/></span></button>)}
        {dirs.length>200&&<p className="muted small">仅展示前 200 个目录，也可直接输入绝对路径。</p>}
      </div>}
  </section>
}

export function Relay({node,entry,close}:Target&{entry:Entry;close:()=>void}){
  const {me,hosts,transfers}=useWorkspace()
  const candidates=hosts.filter(h=>h.id!==node.id && !h.disabled && canManage(me.profile,h.id))
  const [target,setTarget]=useState<Host>()
  const [folder,setFolder]=useState(dirname(entry.path))
  const [browse,setBrowse]=useState(false)
  const [name,setName]=useState(entry.name)
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const confirm=useWriteApproval()
  const stale=target&&!candidates.some(h=>h.id===target.id&&h.revision===target.revision)
  const destination=join(folder,name)
  const valid=!!target&&!stale&&validPath(folder)&&validName(name)&&validPath(destination)
    &&!protectedPath(destination)&&entry.size<=maxTransfer
  async function start(){
    if(!target||!valid||busy)return
    setBusy(true);setError('')
    try{
      const payload={target:target.id,targetRevision:target.revision,source:entry.path,destination,version:entry.version}
      const approvals=await confirm(node,'files/relay',payload,target)
      if(!approvals)return
      const err=transfers.enqueue({kind:'relay',node,target,path:folder,entry,destination},[pending(entry)],[{approval:approvals[0]}])
      if(err)setError(err)
      else close()
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title="复制到其他节点" description="通过平台中转。浏览器只接收进度和校验结果。" onClose={close} locked={busy} className="relay-modal">
    <div className="form-stack">
      <div className="relay-end">
        <div className="row"><span className="inline min-zero"><Server/><b className="truncate">{node.name}</b></span><span className="mono truncate">{connection(node)}</span></div>
        <div className="row"><span className="inline min-zero"><File/><span className="mono wrap-text"><LiteralPath value={entry.path}/></span></span><span>{bytes(entry.size)}</span></div>
      </div>
      {!candidates.length&&!target?<Empty icon={Server} title="没有其他可用节点" note="需对来源和目标都拥有运维权限。"/>:<>
        <span className="relay-flow"><ArrowDown/> SFTP</span>
        <div className="form-stack">
          <Field label="目标节点"><Select label="目标节点" value={stale?'':target?.id||''} choices={[['','选择接收文件的节点'],...candidates.map((h):[string,string]=>[h.id,h.name+'  ·  '+connection(h)])]}
            onChange={id=>{setTarget(candidates.find(h=>h.id===id));setError('');setBrowse(false)}}/></Field>
          {stale&&<Notice tone="warning">目标配置已更新，请重新选择并核对身份。</Notice>}
          <div className="relay-destination">
            <Field label="目标目录" className="min-zero"><TextInput icon={Folder} value={folder} autoComplete="off" spellCheck={false}
              onChange={e=>{setFolder(e.target.value);setError('');setBrowse(false)}}/></Field>
            <Button icon={FolderOpen} aria-pressed={browse} disabled={!target||stale}
              onClick={()=>{if(!validPath(folder))setFolder('/');setBrowse(!browse)}}>{browse?'收起':'浏览'}</Button>
          </div>
          {browse&&target&&!stale&&validPath(folder)&&<FolderPicker node={target} path={folder} choose={p=>{setError('');setFolder(p)}}/>}
          <Field label="目标文件名"><TextInput required value={name} autoComplete="off" onChange={e=>{setName(e.target.value);setError('')}}/></Field>
          <div className="ops-caption"><ShieldCheck/>文件将以 0600 权限新建。同名文件不会被覆盖。完成后回读并比对 SHA-256。</div>
          {target&&!valid&&!stale&&<Notice tone="warning">请使用有效的绝对路径，避免特殊字符或受保护的目录。</Notice>}
        </div>
        {error&&<Notice tone="error">{error}</Notice>}
      </>}
    </div>
    <Actions>
      <Button disabled={busy} onClick={close}>{!candidates.length?'关闭':'取消'}</Button>
      {!!candidates.length&&<Button variant="primary" icon={ArrowRightLeft} busy={busy} disabled={!valid} onClick={start}>开始复制</Button>}
    </Actions>
  </Modal>
}
