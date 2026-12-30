import { useEffect, useRef, useState, type DragEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { toast } from 'sonner'
import { ChevronRight, CornerDownLeft, File, FileArchive, FileCode2, FileText, Folder, HardDrive, Link, Pencil, Shield } from 'lucide-react'
import type { Target } from '../shared'
import { checksum } from './checksum'
import { dateTime } from '../../format'
import { LiteralPath, Button, CopyButton, IconButton, Modal, TextInput } from '../../ui'
import { directoryPath, listOnly, maxEdit, maxTransfer, names, validPath, type Entry } from './model'

export function FileIcon({entry}:{entry:Entry}){
  if(entry.kind==='dir')return <Folder className="folder-icon"/>
  if(entry.kind==='link')return <Link className="link-icon"/>
  if(entry.kind==='special')return <Shield/>
  if(/\.(zip|gz|bz2|xz|tgz|rar|7z|tar)$/i.test(entry.name))return <FileArchive className="archive-icon"/>
  if(/\.(sh|py|js|ts|conf|yaml|yml|json|service|env|ini)$/i.test(entry.name))return <FileCode2 className="code-icon"/>
  if(/\.(txt|log|md|csv)$/i.test(entry.name))return <FileText className="text-icon"/>
  return <File/>
}
export function Breadcrumbs({path,navigate}:{path:string;navigate:(p:string)=>void}){
  const [edit,setEdit]=useState(false)
  const [draft,setDraft]=useState('')
  const container=useRef<HTMLDivElement>(null)
  useEffect(()=>{
    if(container.current)container.current.scrollLeft=container.current.scrollWidth
  },[path,edit])
  const parts=path.slice(1).split('/').filter(Boolean)
  const open=()=>{setDraft(path);setEdit(true)}
  if(edit)return <form className="path-edit" onSubmit={e=>{
    e.preventDefault()
    const clean=directoryPath(draft)
    if(!validPath(clean)){toast.error('请使用规范的绝对路径，例如 /var/log');return}
    navigate(clean);setEdit(false)
  }}>
    <TextInput className="mono" autoFocus autoComplete="off" spellCheck={false} aria-label="目录路径" onFocus={e=>e.target.select()}
      onKeyDown={e=>{if(e.key==='Escape')setEdit(false)}} value={draft} onChange={e=>setDraft(e.target.value)}/>
    <IconButton icon={CornerDownLeft} label="转到路径" type="submit" size="sm"/>
    <Button size="sm" variant="ghost" onClick={()=>setEdit(false)}>取消</Button>
  </form>
  return <div className="file-location">
    <div className="file-crumbs" ref={container}>
      <button onClick={()=>navigate('/')} aria-label="根目录"><HardDrive/> /</button>
      {parts.map((p,i)=><span className="inline" key={i}>
        <ChevronRight/><button onClick={()=>navigate('/'+parts.slice(0,i+1).join('/'))}><LiteralPath value={p}/></button>
      </span>)}
    </div>
    <IconButton label="输入路径" icon={Pencil} size="sm" onClick={open}/>
    <CopyButton text={path} label="复制路径"/>
  </div>
}

export function Details({entry,close,node}:Target&{entry:Entry;close:()=>void}){
  const canVerify=entry.kind==='file'&&!listOnly(entry.path)&&entry.size<=maxTransfer
  const hash=useQuery({queryKey:['file-checksum',node.id,node.revision,entry.path,entry.version],enabled:false,
    queryFn:({signal})=>checksum(node,entry,signal),gcTime:0})
  return <Modal title="文件属性" description={<LiteralPath value={entry.name}/>} onClose={close}>
    <dl className="data-lines">
      <div><dt>位置</dt><dd className="mono"><LiteralPath value={entry.path}/><CopyButton text={entry.path}/></dd></div>
      <div><dt>类型</dt><dd>{names[entry.kind]}</dd></div>
      <div><dt>大小</dt><dd>{entry.size.toLocaleString()} B</dd></div>
      <div><dt>修改时间</dt><dd>{dateTime(entry.modified,true)}</dd></div>
      <div><dt>UID / GID</dt><dd>{entry.uid} / {entry.gid}</dd></div>
      <div><dt>权限</dt><dd className="mono">{entry.permissions} ({entry.mode})</dd></div>
      {canVerify&&<div><dt>SHA-256</dt><dd className="file-hash">
        {hash.data?<span className="inline"><code>{hash.data.digest}</code><CopyButton text={hash.data.digest} label="复制 SHA-256"/></span>:
          <Button size="sm" busy={hash.isFetching} onClick={()=>hash.refetch()}>计算摘要</Button>}
        {hash.error&&<p className="danger small">{hash.error.message}</p>}
      </dd></div>}
    </dl>
    {entry.specialMode&&<p className="ops-caption">含 sticky、setuid 或 setgid 特殊权限位，禁止在线改权和替换内容。</p>}
    {entry.kind==='link'&&<p className="ops-caption">出于安全考虑，文件工具不打开符号链接的目标。</p>}
    {entry.kind==='file'&&entry.size>maxEdit&&<p className="ops-caption">在线编辑限 1 MiB 以内的 UTF-8 文本文件。</p>}
  </Modal>
}

export function useFilePick(enabled:boolean,transfer:(files:File[])=>void){
  const [dragging,setDragging]=useState(false)
  const dragCount=useRef(0)
  const input=useRef<HTMLInputElement>(null)
  const pick=(files:File[])=>{
    if(files.length>25){toast.error('单次最多上传 25 个文件');return}
    if(enabled&&files.length)transfer(files)
  }
  function drop(e:DragEvent){
    e.preventDefault()
    dragCount.current=0;setDragging(false)
    if(!enabled)return
    if(Array.from(e.dataTransfer.items).some(item=>item.webkitGetAsEntry?.()?.isDirectory)){
      toast.error('请直接选择文件，不支持上传目录');return
    }
    pick(Array.from(e.dataTransfer.files))
  }
  const dragProps={
    onDrop:drop,
    onDragOver:(e:DragEvent)=>e.preventDefault(),
    onDragEnter:(e:DragEvent)=>{
      if(!enabled||!e.dataTransfer.types.includes('Files'))return
      e.preventDefault()
      dragCount.current++;setDragging(true)
    },
    onDragLeave:()=>{
      dragCount.current=Math.max(0,dragCount.current-1)
      if(!dragCount.current)setDragging(false)
    },
  }
  return {input,dragging,pick,dragProps}
}
