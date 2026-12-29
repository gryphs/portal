import { useEffect, useRef, useState } from 'react'
import { CheckCircle2, CircleAlert, Download, File, Upload, X } from 'lucide-react'
import { downloadFile, message, upload } from '../../api'
import { bytes, download, join, percent } from '../../format'
import { Actions, Button, IconButton, Modal, Notice } from '../../ui'
import type { Target } from '../shared'
import { maxTransfer, type Entry, validName } from './model'

type Props=Target&{path:string;files?:File[];entry?:Entry;close:()=>void;saved:()=>void}
type Pending={local?:File;name:string;size:number;fraction:number;done:boolean;error?:string}
function pending(file:File|Entry,local?:File):Pending{
  return {local,name:file.name,size:file.size,fraction:0,done:false,
    error:file.size>maxTransfer?'超过 512 MiB':!validName(file.name)?'名称无效':undefined}
}
export function Transfer({node,path,files,entry,close,saved}:Props){
  const [items,setItems]=useState<Pending[]>(()=>entry?[pending(entry)]:(files||[]).map(f=>pending(f,f)))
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
        if(entry){
          const blob=await downloadFile(node,entry.path,entry.version,c.signal,progress)
          if(!c.signal.aborted)download(blob,entry.name)
        }else if(item.local){
          await upload(node,join(path,item.name),item.local,progress,c.signal)
        }
        update(i,{done:true,fraction:1})
      }catch(err){update(i,{error:message(err)})}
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
            <div className="row">
              <progress max={1} value={item.fraction}/>
              <span className="small muted">{item.fraction===1?'正在确认':percent(item.fraction)}</span>
            </div>:item.done?<span className="positive small">{entry?'已送交浏览器保存':'已上传'}</span>:null}
        </div>
        {!busy&&!finished&&!entry&&<IconButton label="移除" icon={X} size="sm" onClick={()=>setItems(list=>list.filter((_,k)=>k!==i))}/>}
      </div>)}
    </div>
    {finished?<Notice tone={success===items.length?'positive':'warning'}>完成 {success} / {items.length} 项。{success!==items.length&&'若传输曾中断，请刷新后核对远程状态。'}</Notice>:
      <p className="ops-caption">{entry?'传输完成后由浏览器保存文件。请妥善保管下载内容。':'逐个上传到当前目录，使用 0600 权限创建。已有同名文件时会跳过，不会覆盖。'}</p>}
    <Actions>
      {busy?<Button icon={X} variant="danger" onClick={()=>controller.current?.abort()}>取消传输</Button>:<>
        <Button onClick={close}>{finished?'关闭':'取消'}</Button>
        {!finished&&<Button icon={entry?Download:Upload} variant="primary" disabled={!allowed.length} onClick={start}>{entry?'开始下载':'上传 '+allowed.length+' 个文件'}</Button>}
      </>}
    </Actions>
  </Modal>
}

