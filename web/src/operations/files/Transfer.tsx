import { useEffect, useRef, useState } from 'react'
import { CheckCircle2, CircleAlert, Download, File, Upload, X } from 'lucide-react'
import { message } from '../../api'
import { bytes, connection, join, percent } from '../../format'
import { LiteralPath, Actions, Button, CopyButton, IconButton, Modal, Notice, Toggle } from '../../ui'
import { useWorkspace } from '../../workspace'
import type { Target } from '../shared'
import { useWriteApproval } from '../WriteApproval'
import { localChecksum, type LocalChecksum } from './checksum'
import type { Entry } from './model'
import { pending, type Part } from './queue'

type Props=Target&{path:string;files?:File[];entry?:Entry;close:()=>void}
export function Transfer({node,path,files,entry,close}:Props){
  const [items,setItems]=useState<Part[]>(()=>entry?[pending(entry)]:(files||[]).map(f=>pending(f,f)))
  const [verify,setVerify]=useState(true)
  const [error,setError]=useState('')
  const [working,setWorking]=useState<{index:number;fraction:number}>()
  const current=useRef<AbortController|null>(null)
  const {transfers}=useWorkspace()
  const confirm=useWriteApproval()
  useEffect(()=>()=>current.current?.abort(),[])
  const valid=items.filter(v=>!v.error)
  async function start(){
    if(current.current)return
    if(entry){
      const err=transfers.enqueue({kind:'download',node,path,verify,entry},items)
      if(err)setError(err)
      else close()
      return
    }
    const controller=new AbortController()
    const {signal}=controller
    current.current=controller
    setError('')
    try{
      const checks:LocalChecksum[]=[]
      for(const [index,item] of valid.entries()){
        if(!item.local)throw new Error('本地文件不可用，请重新选择')
        setWorking({index,fraction:0})
        checks.push(await localChecksum(item.local,signal,fraction=>setWorking({index,fraction})))
      }
      signal.throwIfAborted()
      const intents=valid.map((item,i)=>({path:join(path,item.name),size:item.size,digest:checks[i].digest}))
      const approvals=await confirm(node,'files/upload',{items:intents})
      if(!approvals||signal.aborted)return
      const permits=approvals.map((approval,i)=>({approval,checksum:checks[i]}))
      const err=transfers.enqueue({kind:'upload',node,path},items,permits)
      if(err)setError(err)
      else close()
    }catch(err){
      if(!signal.aborted)setError(message(err))
    }finally{
      current.current=null
      setWorking(undefined)
    }
  }
  const count=valid.length
  return <Modal title={entry?'下载文件':'上传文件'} description={<>{node.name} · {connection(node)} · <LiteralPath value={path}/></>} onClose={close} className="transfer-modal" wide>
    <div className="transfer-items">
      {items.map((item,i)=><PartRow key={i} item={item} remove={entry||working?undefined:()=>setItems(list=>list.filter((_,k)=>k!==i))}/>)}
    </div>
    {entry&&<div className="file-check-option">
      <div><b>下载前后校验 SHA-256</b><p>从目标节点额外读取一次文件，浏览器核对摘要后再保存。</p></div>
      <Toggle label="下载前后校验 SHA-256" checked={verify} onChange={setVerify}/>
    </div>}
    <p className="ops-caption">{entry?'传输完成后由浏览器保存文件。请妥善保管下载内容。':'浏览器和节点分别校验 SHA-256，核对无误后以 0600 权限创建文件，不覆盖已有文件。'}</p>
    {working&&<div className="row file-progress" role="status">
      <span className="small muted">计算本地摘要 · {working.index+1} / {count}</span>
      <progress aria-label="本地校验进度" max={count} value={working.index+working.fraction}/>
    </div>}
    {error&&<Notice tone="error">{error}</Notice>}
    <Actions>
      <Button onClick={close}>取消</Button>
      <Button icon={entry?Download:Upload} variant="primary" busy={!!working} disabled={!count} onClick={start}>{entry?'开始下载':'上传 '+count+' 个文件'}</Button>
    </Actions>
  </Modal>
}

export function PartRow({item,remove,active,result}:{item:Part;remove?:()=>void;active?:boolean;result?:string}){
  const readingBack=item.fraction>=1&&item.status==='正在上传'
  const eta=item.speed?Math.ceil(item.size*(1-item.fraction)/item.speed):0
  return <div className="transfer-item">
    {item.error?<CircleAlert className="danger"/>:item.done?<CheckCircle2 className="positive"/>:<File/>}
    <div className="grow">
      <div className="row"><b className="truncate" title={item.name}><LiteralPath value={item.name}/></b>
        <span className="small muted">{bytes(item.size)}</span></div>
      {item.error?<div className="danger small">{item.error}</div>:active?
        <div className="row file-progress">
          <span className="small muted">{readingBack?'节点回读校验':item.status||'正在准备'}</span>
          <progress aria-label="传输进度" max={1} value={readingBack?undefined:item.fraction||undefined}/>
          {item.fraction>0&&item.fraction<1&&<span className="small muted">{percent(item.fraction*100)}</span>}
          {!!item.speed&&eta>0&&<span className="small muted">{bytes(item.speed)}/s · 本阶段约 {eta>90?Math.ceil(eta/60)+' 分钟':eta+' 秒'}</span>}
        </div>:item.done?<div className="file-verified">
          <span className="positive small">{result}{item.proof&&item.proof.using!=='SFTP'&&' · 已核验 SHA-256'}</span>
          {item.proof&&<details><summary>查看摘要</summary><div className="inline">
            <code>{item.proof.digest}</code><CopyButton text={item.proof.digest} label="复制 SHA-256"/>
          </div><span className="small muted">{item.proof.using==='SFTP'?'服务端回读核验':'本地校验使用 '+item.proof.using}</span></details>}
        </div>:null}
    </div>
    {remove&&<IconButton label="移除" icon={X} size="sm" onClick={remove}/>}
  </div>
}
