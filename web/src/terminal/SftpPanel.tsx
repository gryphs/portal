import { lazy, Suspense, useState } from 'react'
import { ArrowDownToLine, ArrowRightToLine, ArrowUp, ChevronRight, Copy, Ellipsis, LocateFixed, Eye, EyeOff, FilePlus2, FolderInput, FolderOpen, FolderPlus, RefreshCw, Shield, Upload, X } from 'lucide-react'
import { toast } from 'sonner'
import { bytes, connection, cx, dirname } from '../format'
import { LiteralPath, Button, IconButton, Item, Loading, Menu, MenuDivider, SearchBox, useConfirm } from '../ui'
import { useWorkspace } from '../workspace'
import { useRemote, Result, usePages, type Target } from '../operations/shared'
import { listOnly, maxEdit, maxTransfer, protectedPath, type Entry, type Directory } from '../operations/files/model'
import { Breadcrumbs, Details, FileIcon, useFilePick } from '../operations/files/Widgets'
import { ActionDialog } from '../operations/files/Actions'
import { Transfer } from '../operations/files/Transfer'
import type { DirectoryHints } from './directory'
import { JumpDirectory } from './JumpDirectory'
import { unsafePaste } from './commandText'
import '../operations/operations.css'
import '../operations/files/files.css'
import './sftp.css'

const Editor=lazy(()=>import('../operations/files/Editor'))
type Sheet={type:'jump';hints:DirectoryHints}|{type:'editor';entry?:Entry}|{type:'mkdir'}|{type:'transfer';entry?:Entry;files?:File[]}|{type:'info';entry:Entry}

type Props=Target&{
  directory:string
  hints:()=>DirectoryHints
  editable:boolean
  remember:(path:string)=>void
  close:()=>void
  insert:(value:string)=>boolean
}

export default function SftpPanel({node,directory,hints,editable,remember,close,insert}:Props) {
  const {go}=useWorkspace()
  const confirm=useConfirm()
  const [path,setPath]=useState(directory)
  const [sheet,setSheet]=useState<Sheet|null>(null)
  const [hidden,setHidden]=useState(false)
  const [text,setText]=useState('')
  const query=useRemote<Directory>(node,'files?path='+encodeURIComponent(path))
  const canCreate=query.isSuccess&&!listOnly(path)
  const {input,dragging,dragProps,pick}=useFilePick(canCreate&&!sheet,files=>setSheet({type:'transfer',files}))
  const word=text.trim().toLowerCase()
  const visible=(query.data?.items||[]).filter(f=>(hidden||!f.name.startsWith('.'))&&(!word||f.name.toLowerCase().includes(word)))
  const {items,reset,pagination}=usePages(visible,60)
  function navigate(value:string){
    setPath(value);remember(value);setText('');reset()
  }
  function show(entry:Entry) {
    if(entry.kind==='dir'){navigate(entry.path);return}
    if(entry.kind==='file'&&entry.size<=maxEdit&&!protectedPath(entry.path)){
      setSheet({type:'editor',entry})
    }else setSheet({type:'info',entry})
  }
  async function fill(full:string,cd=false) {
    // Always use one shell-quoted word. Give the user a chance to check the
    // foreground program and terminal target before any bytes are sent.
    if(!editable||unsafePaste(full)){toast.error('当前无法安全填入路径');return}
    const value=(cd?'cd -- ':'')+"'"+full.replaceAll("'","'\\''")+"'"
    if(!await confirm({title:cd?'填入切换目录命令？':'填入文件路径？',description:<>
      <b>{node.name}</b> · <span className="mono">{connection(node)}</span>
      <p className="mono">完整路径 · <LiteralPath value={full}/></p>
      <p className="target-command mono" dir="ltr">{value}</p>
      请确认当前在兼容 POSIX 的 shell 提示符处，未处于引号内。只填入上方内容，不附带回车。
    </>,confirm:'填入终端'}))return
    if(!insert(value))toast.error('终端状态已改变，未填入内容')
    else if(matchMedia('(max-width: 900px)').matches)close()
  }
  const done=()=>setSheet(null)
  const saved=()=>{done();void query.refetch()}
  const disabled=!query.isSuccess
  return <aside className="sftp-panel" aria-label="SFTP 文件" {...dragProps}>
    {dragging&&<div className="drop-zone"><Upload/>上传至 {node.name}<span className="mono wrap-text"><LiteralPath value={path}/></span></div>}
    <div className="sftp-head">
      <div className="min-zero"><div className="inline"><b>SFTP</b><strong className="truncate">{node.name}</strong></div>
        <small className="mono truncate">{connection(node)}</small>
      </div>
      <IconButton label="在文件管理中打开" icon={FolderOpen} onClick={()=>go('files',node,path)}/>
      <IconButton label="关闭 SFTP 面板" icon={X} onClick={close}/>
    </div>
    <div className="sftp-path"><Breadcrumbs path={path} navigate={navigate}/></div>
    <div className="sftp-actions">
      <IconButton icon={ArrowUp} size="sm" label="上级目录" disabled={path==='/'} onClick={()=>navigate(dirname(path))}/>
      <IconButton icon={RefreshCw} size="sm" label="刷新目录" busy={query.isFetching} onClick={()=>query.refetch()}/>
      <IconButton icon={FolderPlus} size="sm" label="新建目录" disabled={!canCreate} onClick={()=>setSheet({type:'mkdir'})}/>
      <IconButton icon={FilePlus2} size="sm" label="新建文件" disabled={!canCreate} onClick={()=>setSheet({type:'editor'})}/>
      <IconButton icon={hidden?EyeOff:Eye} size="sm" label={hidden?'隐藏点文件':'显示点文件'} className={cx(hidden&&'active')} onClick={()=>{setHidden(!hidden);reset()}}/>
      <div className="grow"/>
      <Button icon={Upload} size="sm" variant="soft" disabled={!canCreate} onClick={()=>input.current?.click()}>上传</Button>
      <input ref={input} hidden type="file" multiple onChange={e=>{pick(Array.from(e.target.files||[]));e.target.value=''}}/>
    </div>
    <SearchBox placeholder="筛选当前目录" value={text} onChange={v=>{setText(v);reset()}}/>
    <div className="sftp-list" key={path+':'+items.at(0)?.name}>
      <Result query={query}>{data=><>
        {items.map(entry=><div key={entry.name} className="sftp-item">
          <button type="button" className={cx('file-title',entry.kind)} onClick={()=>show(entry)} title={entry.name}>
            <FileIcon entry={entry}/><span className="truncate"><LiteralPath value={entry.name}/></span>
            {entry.kind==='file'?<small>{bytes(entry.size)}</small>:entry.kind==='dir'?<ChevronRight/>:null}
          </button>
          <Menu trigger={<Button size="sm" className="icon-btn" variant="ghost" aria-label={entry.name+' 操作'} icon={Ellipsis}/>}>
            {entry.kind==='file'&&<Item icon={ArrowDownToLine} disabled={listOnly(entry.path)||entry.size>maxTransfer} onClick={()=>setSheet({type:'transfer',entry})}>下载文件</Item>}
            <Item icon={Copy} onClick={()=>void navigator.clipboard.writeText(entry.path).then(()=>toast.success('已复制路径'),()=>toast.error('无法写入剪贴板'))}>复制完整路径</Item>
            <Item icon={ArrowRightToLine} disabled={!editable} onClick={()=>void fill(entry.path)}>将路径填入终端</Item>
            {entry.kind==='dir'&&<Item icon={FolderInput} disabled={!editable} onClick={()=>void fill(entry.path,true)}>填入 cd 命令</Item>}
            <MenuDivider/>
            <Item icon={Shield} onClick={()=>setSheet({type:'info',entry})}>文件属性</Item>
          </Menu>
        </div>)}
        {!items.length&&<p>{data.items.length?'没有可见的匹配项':'空目录'}</p>}
        {!!data.skipped&&<p>已跳过 {data.skipped} 个不可用文件名</p>}
      </>}</Result>
    </div>
    {pagination}
    <div className="sftp-foot">
      <span>{disabled?'不可用':visible.length+' 项'}</span>
      <IconButton icon={LocateFixed} label="从终端定位目录" size="sm" onClick={()=>setSheet({type:'jump',hints:hints()})}/>
      <Button icon={FolderInput} disabled={disabled||!editable} variant="ghost" size="sm" onClick={()=>fill(path,true)}>填入 cd 命令</Button>
    </div>
    {sheet?.type==='jump'&&<JumpDirectory node={node} hints={sheet.hints} close={done} navigate={navigate}/>}
    {sheet?.type==='info'&&<Details node={node} entry={sheet.entry} close={done}/>}
    {sheet?.type==='transfer'&&<Transfer files={sheet.files} entry={sheet.entry} path={path} node={node} close={done}/>}
    {sheet?.type==='mkdir'&&<ActionDialog action="mkdir" node={node} path={path} close={done} saved={saved}/>}
    {sheet?.type==='editor'&&<Suspense fallback={<Loading/>}>
      <Editor entry={sheet.entry} node={node} path={path} close={done} saved={saved}/>
    </Suspense>}
  </aside>
}
