import { lazy, Suspense, useMemo, useState } from 'react'
import * as ContextMenu from '@radix-ui/react-context-menu'
import { toast } from 'sonner'
import {
  ArrowDown, ArrowLeft, ArrowRight, ArrowRightLeft, ArrowUp, ArrowUpDown, Clipboard, Download, Ellipsis,
  Eye, EyeOff, FilePlus2, FolderOpen, FolderPlus, HardDrive,
  KeyRound, LockKeyhole, Pencil, PencilLine, RefreshCw, Shield, Trash2, Upload, type LucideIcon,
} from 'lucide-react'
import { message, nodePost } from '../../api'
import { bytes, cx, dateTime, dirname } from '../../format'
import { useWorkspace } from '../../workspace'
import { LiteralPath, Button, Empty, IconButton, Item, Loading, Menu, MenuDivider, Modal, Notice, SearchBox, Tip, useConfirm } from '../../ui'
import { Result, ToolHeader, usePages, useRemote, type Target } from '../shared'
import { ActionDialog } from './Actions'
import { Transfer } from './Transfer'
import { Relay } from './Relay'
import { maxEdit, maxTransfer, names, protectedPath, type Action, type Directory, type Entry } from './model'
import { FileIcon, Breadcrumbs, Details, useFilePick } from './Widgets'
import './files.css'

const Editor=lazy(()=>import('./Editor'))
type Sheet={type:'relay';entry:Entry}|{type:'editor';entry?:Entry}|{type:'action';action:Action;entry?:Entry}|{type:'transfer';entry?:Entry;files?:File[]}|{type:'info';entry:Entry}
type Sort='name'|'size'|'modified'|'mode'|'uid'
type Choice={icon:LucideIcon;text:string;run:()=>void;danger?:boolean;divide?:boolean;disabled?:boolean}
const sorts:[Sort,string][]=[['name','名称'],['size','大小'],['modified','修改时间'],['mode','权限'],['uid','UID / GID']]
const nameSort=new Intl.Collator('zh-CN',{numeric:true})
export default function Files({node}:Target){
  const {location,go}=useWorkspace()
  const [path,setPath]=useState(location.target||'/')
  const [previous,setPrevious]=useState<string[]>([])
  const [next,setNext]=useState<string[]>([])
  const [hidden,setHidden]=useState(false)
  const [sheet,setSheet]=useState<Sheet|null>(null)
  const [text,setText]=useState('')
  const [sort,setSort]=useState<Sort>('name')
  const [direction,setDirection]=useState(1)
  const [deleting,setDeleting]=useState(false)
  const confirm=useConfirm()
  const query=useRemote<Directory>(node,'files?path='+encodeURIComponent(path))
  const visible=useMemo(()=>{
    const word=text.trim().toLowerCase()
    return (query.data?.items||[]).filter(f=>(hidden||!f.name.startsWith('.'))&&(!word||f.name.toLowerCase().includes(word)))
      .sort((a,b)=>{
        const kind=Number(b.kind==='dir')-Number(a.kind==='dir')
        const byName=nameSort.compare(a.name,b.name)
        const left=a[sort],right=b[sort]
        return kind||direction*(sort==='name'?byName:left<right?-1:left>right?1:0)||byName
      })
  },[query.data,hidden,text,sort,direction])
  const {items,reset,pagination}=usePages(visible,40)
  function navigate(to:string,step=0){
    if(to===path)return
    if(step===-1){
      setPrevious(previous.slice(0,-1))
      setNext([...next,path])
    }else{
      setPrevious([...previous.slice(-60),path])
      setNext(step===1?next.slice(0,-1):[])
    }
    reset();setText('');setPath(to)
  }
  async function erase(entry:Entry){
    if(deleting||!await confirm({title:'永久删除'+names[entry.kind]+'？',description:<>
      即将从节点 <strong>{node.name}</strong> 删除
      <p className="target-command mono"><LiteralPath value={entry.path}/></p>
      {entry.kind==='dir'?'只允许删除空目录。':entry.kind==='link'?'仅删除链接本身。':''}操作无法撤销，请先确认已有备份。
    </>,match:entry.name,danger:true,confirm:'永久删除'}))return
    setDeleting(true)
    try{
      await nodePost(node,'files',{action:'delete',path:entry.path,version:entry.version})
      toast.success('已删除 '+entry.name)
    }catch(err){toast.error(message(err))}finally{setDeleting(false);void query.refetch()}
  }
  const info=(entry:Entry)=>setSheet({type:'info',entry})
  const open=(entry:Entry)=>{
    if(entry.kind==='dir'){navigate(entry.path);return}
    if(entry.kind!=='file'||entry.size>maxEdit||protectedPath(entry.path)){info(entry);return}
    setSheet({type:'editor',entry})
  }
  function choices(entry:Entry):Choice[]{
    const mutable=!protectedPath(entry.path)&&entry.kind!=='special'
    const list:Choice[]=[]
    if(entry.kind==='dir'){
      list.push({text:'打开目录',icon:FolderOpen,run:()=>open(entry)},{text:'分析磁盘占用',icon:HardDrive,run:()=>go('disk',node,entry.path)})
    }
    if(entry.kind==='file'){
      list.push({text:'在线编辑',icon:PencilLine,run:()=>open(entry),disabled:!mutable||entry.size>maxEdit||entry.specialMode},
        {text:'下载',icon:Download,run:()=>setSheet({type:'transfer',entry}),disabled:entry.size>maxTransfer},
        {text:'复制到其他节点',icon:ArrowRightLeft,run:()=>setSheet({type:'relay',entry}),disabled:entry.size>maxTransfer})
    }
    list.push({text:'复制完整路径',icon:Clipboard,run:async()=>{
      try{await navigator.clipboard.writeText(entry.path);toast.success('已复制路径')}catch{toast.error('无法写入剪贴板')}
    }},{text:'属性',icon:Shield,run:()=>info(entry)})
    if(mutable){
      list.push({text:'重命名或移动',icon:Pencil,run:()=>setSheet({type:'action',action:'rename',entry}),divide:true})
      if(entry.kind!=='link')list.push({text:'修改权限',disabled:entry.specialMode,icon:KeyRound,run:()=>setSheet({type:'action',action:'chmod',entry})})
      list.push({text:'删除',icon:Trash2,run:()=>erase(entry),danger:true,disabled:deleting})
    }
    return list
  }
  const close=()=>setSheet(null)
  const saved=()=>{close();void query.refetch()}
  const {input,dragging,dragProps,pick}=useFilePick(query.isSuccess&&!sheet,files=>setSheet({type:'transfer',files}))
  const total=query.data?.items.length||0
  return <>
    <ToolHeader node={node} noTerminal>
      <Button icon={FolderPlus} disabled={!query.isSuccess} onClick={()=>setSheet({type:'action',action:'mkdir'})}>新建目录</Button>
      <Button icon={FilePlus2} disabled={!query.isSuccess} onClick={()=>setSheet({type:'editor'})}>新建文件</Button>
      <Button icon={Upload} variant="primary" disabled={!query.isSuccess} onClick={()=>input.current?.click()}>上传</Button>
      <input ref={input} hidden type="file" multiple onChange={e=>{pick(Array.from(e.target.files||[]));e.target.value=''}}/>
    </ToolHeader>
    <section className="card files-panel" {...dragProps}>
      {dragging&&<div className="drop-zone"><Upload/>上传至 {node.name}<span className="mono wrap-text"><LiteralPath value={path}/></span></div>}
      <div className="file-toolbar">
        <div className="inline file-nav">
          <IconButton label="后退" icon={ArrowLeft} disabled={!previous.length} onClick={()=>navigate(previous.at(-1)!,-1)}/>
          <IconButton label="前进" icon={ArrowRight} disabled={!next.length} onClick={()=>navigate(next.at(-1)!,1)}/>
          <IconButton label="上级目录" icon={ArrowUp} disabled={path==='/'} onClick={()=>navigate(dirname(path))}/>
          <IconButton label="刷新文件列表" icon={RefreshCw} busy={query.isFetching} onClick={()=>void query.refetch()}/>
        </div>
        <Breadcrumbs path={path} navigate={navigate}/>
        <SearchBox placeholder="搜索当前目录" value={text} onChange={v=>{setText(v);reset()}}/>
        <IconButton label={hidden?'隐藏点文件':'显示点文件'} icon={hidden?Eye:EyeOff} aria-pressed={hidden} onClick={()=>{setHidden(!hidden);reset()}}/>
      </div>
      {!!query.data?.skipped&&<Notice tone="warning">已跳过 {query.data.skipped} 个名称无法安全显示的项目。</Notice>}
      <Result query={query}>{()=>!items.length?<Empty icon={FolderOpen} title={text?'未找到匹配结果':total?'只包含隐藏文件':'此目录为空'} note="可以拖放本地文件到这里上传。">
        {text&&<Button onClick={()=>setText('')}>清空搜索</Button>}
        {!hidden&&!!total&&<Button onClick={()=>setHidden(true)}>显示点文件</Button>}
      </Empty>:<>
        <div className="table-wrap">
          <table className="data-table files-table">
            <thead><tr>{sorts.map(([key,label])=>{
              const Icon=key!==sort?ArrowUpDown:direction===1?ArrowUp:ArrowDown
              return <th key={key} aria-sort={key!==sort?'none':direction===1?'ascending':'descending'}><button className="sort-link" onClick={()=>{
                setSort(key);setDirection(sort===key?-direction:key==='size'||key==='modified'?-1:1);reset()
              }}>{label}<Icon/></button></th>
            })}<th className="align-right">操作</th></tr></thead>
            <tbody>{items.map(entry=>{
              const options=choices(entry)
              return <ContextMenu.Root key={entry.path}>
                <ContextMenu.Trigger asChild>
                  <tr>
                    <td><button className={cx('file-title',entry.kind)} onClick={()=>open(entry)} title={entry.name}>
                      <FileIcon entry={entry}/>{entry.specialMode&&<Tip label="带特殊权限位，禁止改权与替换"><LockKeyhole className="protected-icon"/></Tip>}<span className="truncate"><LiteralPath value={entry.name}/></span>
                      {protectedPath(entry.path)&&<Tip label="受保护的路径"><LockKeyhole className="protected-icon"/></Tip>}
                    </button></td>
                    <td className="muted">{entry.kind==='file'?bytes(entry.size):'—'}</td>
                    <td className="muted">{dateTime(entry.modified)}</td>
                    <td className="mono"><button className="file-mode" onClick={()=>info(entry)}>{entry.permissions}</button></td>
                    <td className="muted">{entry.uid} / {entry.gid}</td>
                    <td><div className="right-actions">
                      {entry.kind==='file'&&<IconButton label={'下载 '+entry.name} icon={Download} disabled={entry.size>maxTransfer} size="sm" onClick={()=>setSheet({type:'transfer',entry})}/>}
                      <Menu trigger={<Button size="sm" icon={Ellipsis} className="icon-btn" variant="ghost" aria-label={entry.name+' 更多操作'}/>}>
                        {options.map(o=><div key={o.text}>{o.divide&&<MenuDivider/>}<Item icon={o.icon} onClick={o.run} disabled={o.disabled} danger={o.danger}>{o.text}</Item></div>)}
                      </Menu>
                    </div></td>
                  </tr>
                </ContextMenu.Trigger>
                <ContextMenu.Portal>
                  <ContextMenu.Content className="dropdown" collisionPadding={8}>
                    {options.map(o=><div key={o.text}>
                      {o.divide&&<ContextMenu.Separator className="dropdown-separator"/>}
                      <ContextMenu.Item className={cx('dropdown-item',o.danger&&'danger')} disabled={o.disabled} onSelect={o.run}><o.icon/>{o.text}</ContextMenu.Item>
                    </div>)}
                  </ContextMenu.Content>
                </ContextMenu.Portal>
              </ContextMenu.Root>
            })}</tbody>
          </table>
        </div>
        {pagination}
      </>}</Result>
      {query.isSuccess&&<div className="file-footer">
        <span>{visible.length} 项{visible.length!==total&&' / 共 '+total+' 项'}</span>
        <span className="inline"><LockKeyhole/>SFTP · 单文件上限 512 MiB</span>
      </div>}
    </section>
    {sheet?.type==='relay'&&<Relay entry={sheet.entry} node={node} close={close}/>}
    {sheet?.type==='action'&&<ActionDialog action={sheet.action} entry={sheet.entry} path={path} node={node} close={close} saved={saved}/>}
    {sheet?.type==='info'&&<Details node={node} entry={sheet.entry} close={close}/>}
    {sheet?.type==='transfer'&&<Transfer files={sheet.files} entry={sheet.entry} path={path} node={node} close={close}/>}
    {sheet?.type==='editor'&&<Suspense fallback={<Modal title="文件编辑器" onClose={close}><Loading/></Modal>}>
      <Editor entry={sheet.entry} path={path} node={node} close={close} saved={saved}/>
    </Suspense>}
  </>
}

