import { useEffect, useRef, useState } from 'react'
import { CheckCircle2, CircleAlert, Download, File, Upload, X } from 'lucide-react'
import { downloadFile, message, upload } from '../../api'
import { bytes, download, join, percent } from '../../format'
import { Actions, Button, CopyButton, IconButton, Modal, Notice, Toggle } from '../../ui'
import { checksum, localChecksum, type LocalChecksum } from './checksum'
import type { Target } from '../shared'
import { maxTransfer, type Entry, validName } from './model'

type Props=Target&{path:string;files?:File[];entry?:Entry;close:()=>void;saved:()=>void}
type Pending={status?:string;proof?:LocalChecksum;local?:File;name:string;size:number;fraction:number;done:boolean;error?:string}
function pending(file:File|Entry,local?:File):Pending{
  return {local,name:file.name,size:file.size,fraction:0,done:false,
    error:file.size>maxTransfer?'超过 512 MiB':!validName(file.name)?'名称无效':undefined}
}
export function Transfer({node,path,files,entry,close,saved}:Props){
  const [items,setItems]=useState<Pending[]>(()=>entry?[pending(entry)]:(files||[]).map(f=>pending(f,f)))
  const [verify,setVerify]=useState(true)
  const [busy,setBusy]=useState(false)
  const [finished,setFinished]=useState(false)
  const [index,setIndex]=useState(-1)
  const controller=useRef<AbortController|null>(null)
  useEffect(()=>{
    function block(e:BeforeUnloadEvent){if(controller.current){e.preventDefault();e.returnValue=true}}
    window.addEventListener('beforeunload',block)
    return ()=>{controller.current?.abort();window.removeEventListener('beforeunload',block)}
  },[])
  function update(i:number,patch:Partial<Pending>){
    setItems(list=>list.map((item,k)=>k===i?{...item,...patch}:item))
  }
  async function start(){
    if(controller.current||finished)return
    const c=new AbortController()
    controller.current=c
    setBusy(true)
    for(const [i,item] of items.entries()){
      if(item.error||item.done)continue
      if(c.signal.aborted){update(i,{error:'已取消'});continue}
      setIndex(i)
      const progress=(fraction:number)=>update(i,{fraction})
      try{
        let proof:LocalChecksum|undefined
        if(entry){
          update(i,{status:'正在读取节点摘要'})
          const source=verify?await checksum(node,entry,c.signal):null
          update(i,{status:'正在下载',fraction:0})
          const blob=await downloadFile(node,entry.path,entry.version,c.signal,progress)
          if(source){
            update(i,{status:'浏览器校验',fraction:0})
            proof=await localChecksum(blob,c.signal,progress)
            if(proof.digest!==source.digest)throw new Error('摘要不一致，已阻止保存')
          }
          c.signal.throwIfAborted()
          download(blob,entry.name)
        }else if(item.local){
          update(i,{status:'读取本地摘要'})
          proof=await localChecksum(item.local,c.signal,progress)
          update(i,{status:'正在上传',fraction:0})
          await upload(node,join(path,item.name),item.local,proof.digest,progress,c.signal)
        }
        update(i,{done:true,fraction:1,proof})
      }catch(err){update(i,{error:c.signal.aborted?'已取消':message(err)})}
    }
    controller.current=null
    setBusy(false);setIndex(-1);setFinished(true)
    if(!entry)saved()
  }
  const success=items.filter(v=>v.done).length
  const allowed=items.filter(v=>!v.done&&!v.error)
  return <Modal title={entry?'下载文件':'上传文件'} description={node.name+' · '+path} onClose={close} locked={busy} className="transfer-modal" wide>
    <div className="transfer-items">
      {items.map((item,i)=><div className="transfer-item" key={i}>
        {item.error?<CircleAlert className="danger"/>:item.done?<CheckCircle2 className="positive"/>:<File/>}
        <div className="grow">
          <div className="row"><b className="truncate" title={item.name}>{item.name}</b>
            <span className="small muted">{bytes(item.size)}</span></div>
          {item.error?<div className="danger small">{item.error}</div>:busy&&index===i?
            <div className="row file-progress">
              <span className="small muted">{item.fraction===1&&!entry?'节点回读校验':item.status||'正在准备'}</span>
              <progress max={1} value={item.fraction||undefined}/>
              {item.fraction>0&&item.fraction<1&&<span className="small muted">{percent(item.fraction)}</span>}
            </div>:item.done?<div className="file-verified">
              <span className="positive small">{entry?'已送交浏览器保存':'已上传'}{item.proof&&' · 已核验 SHA-256'}</span>
              {item.proof&&<details><summary>查看摘要</summary><div className="inline">
                <code>{item.proof.digest}</code><CopyButton text={item.proof.digest} label="复制 SHA-256"/>
              </div><span className="small muted">本地校验使用 {item.proof.using}</span></details>}
            </div>:null}
        </div>
        {!busy&&!finished&&!entry&&<IconButton label="移除" icon={X} size="sm" onClick={()=>setItems(list=>list.filter((_,k)=>k!==i))}/>}
      </div>)}
    </div>
    {entry&&!finished&&!busy&&<div className="file-check-option">
      <div><b>下载前后校验 SHA-256</b><p>从目标节点额外读取一次文件，浏览器核对摘要后再保存。</p></div>
      <Toggle label="下载前后校验 SHA-256" checked={verify} onChange={setVerify}/>
    </div>}
    {finished?<Notice tone={success===items.length?'positive':'warning'}>完成 {success} / {items.length} 项。{success!==items.length&&'若传输曾中断，请刷新后核对远程状态。'}</Notice>:
      <p className="ops-caption">{entry?'传输完成后由浏览器保存文件。请妥善保管下载内容。':'浏览器和节点分别校验 SHA-256，核对无误后以 0600 权限创建文件，不覆盖已有文件。'}</p>}
    <Actions>
      {busy?<Button icon={X} variant="danger" onClick={()=>controller.current?.abort()}>取消传输</Button>:<>
        <Button onClick={close}>{finished?'关闭':'取消'}</Button>
        {!finished&&<Button icon={entry?Download:Upload} variant="primary" disabled={!allowed.length} onClick={start}>{entry?'开始下载':'上传 '+allowed.length+' 个文件'}</Button>}
      </>}
    </Actions>
  </Modal>
}

