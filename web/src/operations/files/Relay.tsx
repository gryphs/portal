import { useEffect, useRef, useState } from 'react'
import { ArrowDown, ArrowRightLeft, ArrowUp, CheckCircle2, File, Folder, FolderOpen, Server, ShieldCheck, X } from 'lucide-react'
import { message, relayFile, type RelayProgress } from '../../api'
import { bytes, connection, dirname, join, percent } from '../../format'
import { canManage, type Host } from '../../model'
import { Actions, Button, CopyButton, Empty, Field, IconButton, Loading, Modal, Notice, Select, TextInput } from '../../ui'
import { useWorkspace } from '../../workspace'
import { useRemote, type Target } from '../shared'
import { type Directory, type Entry, maxTransfer, protectedPath, validName, validPath } from './model'

function FolderPicker({node,path,choose}:{node:Host;path:string;choose:(dir:string)=>void}){
  const query=useRemote<Directory>(node,'files?path='+encodeURIComponent(path))
  const dirs=query.data?.items.filter(entry=>entry.kind==='dir')||[]
  return <section className="relay-picker">
    <div className="row">
      <IconButton icon={ArrowUp} size="sm" label="上级目录" disabled={path==='/'} onClick={()=>choose(dirname(path))}/>
      <code className="truncate grow" title={path}>{path}</code>
      <span className="muted small">{dirs.length} 个目录</span>
    </div>
    {query.isPending?<Loading/>:query.error?<Notice tone="error">{message(query.error)}</Notice>:
      !dirs.length?<p className="muted small">没有子目录，可使用当前目录。</p>:
      <div className="relay-dirs">
        {dirs.slice(0,200).map(d=><button type="button" key={d.name} onClick={()=>choose(d.path)} title={d.name}><Folder/><span className="truncate">{d.name}</span></button>)}
        {dirs.length>200&&<p className="muted small">仅展示前 200 个目录，也可直接输入绝对路径。</p>}
      </div>}
  </section>
}

export function Relay({node,entry,close}:Target&{entry:Entry;close:()=>void}){
  const {me,hosts,go}=useWorkspace()
  const candidates=hosts.filter(h=>h.id!==node.id && !h.disabled && canManage(me.profile,h.id))
  const [target,setTarget]=useState<Host>()
  const [folder,setFolder]=useState(dirname(entry.path))
  const [browse,setBrowse]=useState(false)
  const [name,setName]=useState(entry.name)
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const [digest,setDigest]=useState('')
  const [step,setStep]=useState<RelayProgress>()
  const ref=useRef<AbortController|null>(null)
  const stale=target&&!candidates.some(h=>h.id===target.id&&h.revision===target.revision)
  const destination=join(folder,name)
  const valid=!!target&&!stale&&validPath(folder)&&validName(name)&&validPath(destination)
    &&!protectedPath(destination)&&entry.size<=maxTransfer
  useEffect(()=>{
    const warn=(e:BeforeUnloadEvent)=>{if(ref.current){e.preventDefault();e.returnValue=true}}
    window.addEventListener('beforeunload',warn)
    return ()=>{ref.current?.abort();window.removeEventListener('beforeunload',warn)}
  },[])
  async function start(){
    if(!target||!valid||ref.current||digest)return
    const controller=new AbortController()
    ref.current=controller
    setBusy(true);setError('');setBrowse(false);setStep(undefined)
    try{
      const sum=await relayFile(node,target,entry.path,destination,entry.version,controller.signal,setStep)
      setDigest(sum)
    } catch (e) {
      setError(controller.signal.aborted?'已取消传输，请检查目标目录。如连接意外中断，可能存在未发布的临时文件。':message(e))
    } finally {ref.current=null;setBusy(false)}
  }
  const done=!!digest
  const verify=step?.phase==='verify'
  const ratio=step?.total?step.completed/step.total:0
  return <Modal title="复制到其他节点" description="通过平台中转。浏览器只接收进度和校验结果。" onClose={close} locked={busy} className="relay-modal">
    <div className="form-stack">
      <div className="relay-end">
        <div className="row"><span className="inline min-zero"><Server/><b className="truncate">{node.name}</b></span><span className="mono truncate">{connection(node)}</span></div>
        <div className="row"><span className="inline min-zero"><File/><span className="mono wrap-text">{entry.path}</span></span><span>{bytes(entry.size)}</span></div>
      </div>
      {!candidates.length&&!target?<Empty icon={Server} title="没有其他可用节点" note="需对来源和目标都拥有运维权限。"/>:<>
        <span className="relay-flow"><ArrowDown/> SFTP</span>
        {!busy&&!done?<div className="form-stack">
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
        </div>:target&&<div className="relay-end">
          <div className="row"><span className="inline min-zero"><Server/><b className="truncate">{target.name}</b></span><span className="mono truncate">{connection(target)}</span></div>
          <div className="mono wrap-text">{destination}</div>
        </div>}
        {busy&&<div role="status" className="relay-progress">
          <div className="row"><b>{verify?'正在回读核验':step?'正在复制文件':'正在验证两端连接'}</b>
            <span className="muted">{step?bytes(step.completed)+' / '+bytes(step.total)+' · '+percent(ratio*100):'请稍候…'}</span>
          </div>
          <progress aria-label="传输进度" value={step?(verify ? .6+.39*ratio : .6*ratio):undefined} max={1}/>
        </div>}
        {digest&&<div role="status" className="relay-receipt">
          <div className="inline positive"><CheckCircle2/>已复制并通过 SHA-256 核验</div>
          <div className="pin-value"><code>{digest}</code><CopyButton text={digest} label="复制 SHA-256"/></div>
        </div>}
        {error&&<Notice tone="error">{error}</Notice>}
      </>}
    </div>
    <Actions>
      {busy?<Button icon={X} variant="danger" onClick={()=>ref.current?.abort()}>取消传输</Button>:<>
        <Button onClick={close}>{done||!candidates.length?'关闭':'取消'}</Button>
        {done&&target?<Button variant="primary" icon={FolderOpen} disabled={stale} onClick={()=>{close();go('files',target,folder)}}>打开目标目录</Button>:
          !!candidates.length&&<Button variant="primary" icon={ArrowRightLeft} disabled={!valid} onClick={start}>开始复制</Button>}
      </>}
    </Actions>
  </Modal>
}
