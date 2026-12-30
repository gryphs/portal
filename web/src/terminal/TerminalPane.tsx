import { useEffect, useRef, useState } from 'react'
import { useParentTabState, useParentTabsetState, type TabNode } from 'react-resizable-panels'
import {
  ArrowDown, CaseSensitive, Check, ChevronDown, ChevronUp, Clipboard, Columns2,
  Copy, Download, Ellipsis, Eraser, FileCode2, FolderOpen, Keyboard, KeyboardOff, LoaderCircle, LockKeyhole,
  Pencil, PlusSquare, Power, RefreshCw, Search, SquarePen, X,
} from 'lucide-react'
import { toast } from 'sonner'
import { connection, cx } from '../format'
import { Actions, Button, IconButton, Item, Menu, MenuDivider, Modal, Notice, useConfirm } from '../ui'
import { useWorkspace } from '../workspace'
import { TerminalEngine, themes, type Phase, type Target, type TerminalAction } from './engine'
import { useTerm } from './TerminalWorkspace'
import { Keypad } from './Keypad'
import { Commands } from './Commands'
import type { TerminalNetwork } from './network'
import { LocalLine, NetworkStatus } from './NetworkStatus'
import { unsafePaste, validCommand } from './commandText'

export function TerminalPane({tab}:{tab:TabNode<Target>}) {
  const {active,full,focused,prefs,change,select,status,mark,close,rename,toggleFiles,register}=useTerm()
  const {hosts,connect,go}=useWorkspace()
  const confirm=useConfirm()
  const node=hosts.find(h=>h.id===tab.data.id)
  const target=tab.data
  const parent=useParentTabState()
  const setState=useParentTabsetState()
  const shown=active&&!!parent?.isVisible
  const front=shown&&focused===tab.id
  const el=useRef<HTMLDivElement>(null)
  const engine=useRef<TerminalEngine | null>(null)
  const [phase,setPhase]=useState<Phase>('connecting')
  const [hint,setHint]=useState('')
  const [gpu,setGPU]=useState(false)
  const [network,setNetwork]=useState<TerminalNetwork>()
  const [draft,setDraft]=useState(false)
  const [sessionID,setSessionID]=useState('')
  const [bell,setBell]=useState(false)
  const [size,setSize]=useState({cols:80,rows:24})
  const [hasScrolled,setHasScrolled]=useState(false)
  const [searchOpen,setSearchOpen]=useState(false)
  const [query,setQuery]=useState('')
  const [sensitive,setSensitive]=useState(false)
  const [results,setResults]=useState([0,0])
  const [multiline,setMultiline]=useState('')
  const [menu,setMenu]=useState<{x:number;y:number} | null>(null)
  const [snips,setSnips]=useState(false)
  const [expanded,setExpanded]=useState(false)
  const [control,setControl]=useState(false)
  const [locked,setLocked]=useState(false)
  const activity=useRef<''|'output'|'bell'>('')
  const search=useRef<HTMLInputElement>(null)
  const open=phase==='open'
  const editable=open&&!locked
  const disconnected=phase==='closed'||phase==='error'
  const stale=!node||node.revision!==target.revision
  const code=themes[prefs.palette]
  const focus=()=>requestAnimationFrame(()=>{
    if (el.current?.offsetWidth && el.current.closest('.term-pane.front') && !document.querySelector('[role=dialog]')) engine.current?.focus()
  })
  const showSearch=()=>{
    setSearchOpen(true)
    requestAnimationFrame(()=>{search.current?.focus();search.current?.select()})
  }
  const hideSearch=()=>{
    setSearchOpen(false)
    engine.current?.search.clearDecorations()
    focus()
  }
  function toggleLock(){
    if(!open)return
    engine.current?.setLocked(!locked)
    setLocked(!locked)
    setControl(false)
    setExpanded(false)
    mark(tab.id,{locked:!locked})
    focus()
  }
  function notify(kind:'output'|'bell'){
    // Mark each background tab just once. A bell takes priority over output.
    if(front&&!document.hidden || activity.current===kind || activity.current==='bell')return
    activity.current=kind
    mark(tab.id,{activity:kind})
  }
  useEffect(()=>{
    if(!front)return
    function clear(){
      if(document.hidden||!activity.current)return
      activity.current=''
      mark(tab.id,{activity:''})
    }
    clear()
    document.addEventListener('visibilitychange',clear)
    return ()=>document.removeEventListener('visibilitychange',clear)
  },[front,mark,tab.id])
  function handleAction(name:TerminalAction) {
    switch (name) {
      case 'lock': toggleLock();return
      case 'commands': if(editable)setSnips(true);return
      case 'draft': if(editable&&!stale)setDraft(true);return
      case 'copy': void engine.current?.copy();break
      case 'paste': void engine.current?.paste();break
      case 'search': showSearch();return
      case 'duplicate': if(node)connect(node);return
      case 'split': if(node)connect(node,'right');return
      case 'close': void close(tab);return
      case 'zoomIn': change({fontSize:prefs.fontSize+1});break
      case 'zoomOut': change({fontSize:prefs.fontSize-1});break
      case 'zoomReset': change({fontSize:14});break
    }
    focus()
  }
  function handlePaste(text:string) {
    if (!editable) return
    if (text.length>128*1024) { toast.error('大段内容请使用文件上传');return }
    if (unsafePaste(text)) { toast.error('已拦截含不可见控制字符的粘贴');return }
    if (/[\r\n\t]/.test(text) || text.length>600) { setMultiline(text);return }
    engine.current?.terminal.paste(text)
    focus()
  }
  const callbacks=useRef({handleAction,handlePaste,notify})
  callbacks.current={handleAction,handlePaste,notify}

  useEffect(()=>{
    if (!el.current) return
    let bellTimer=0
    const term=new TerminalEngine(el.current,target,prefs,{
      network:setNetwork,
      status:(value,detail,id)=>{
        setSessionID(id||'')
        if(value!=='open'){
          if(value!=='waiting')setNetwork(undefined)
          setDraft(false)
          setMultiline('')
          setSnips(false)
          setControl(false)
          setExpanded(false)
        }
        setPhase(value)
        setHint(detail || '')
        status(tab.id,value,id)
      },
      size:setSize,
      output:()=>callbacks.current.notify('output'),
      bell:()=>{callbacks.current.notify('bell');setBell(true);clearTimeout(bellTimer);bellTimer=window.setTimeout(()=>setBell(false),300)},
      action:name=>callbacks.current.handleAction(name),
      paste:text=>callbacks.current.handlePaste(text),
      results:(index,count)=>setResults([index,count]),
      renderer:setGPU,
      scroll:bottom=>setHasScrolled(!bottom),
    })
    engine.current=term
    const release=register(tab.id,{focus,terminal:term.terminal,directories:hostname=>term.directories(hostname),review:()=>term.review(),fill:text=>{
      if(!el.current?.offsetWidth||!el.current.closest('.term-pane.front')||term.terminal.options.disableStdin||unsafePaste(text)||/[\n\r\t]/.test(text))return false
      term.terminal.paste(text)
      focus()
      return true
    }})
    return ()=>{release();clearTimeout(bellTimer);term.dispose();engine.current=null}
    // An existing PTY always retains its verified connection target.
  },[tab.id])

  useEffect(()=>{engine.current?.apply(prefs)},[prefs])
  useEffect(()=>{if(!front){setControl(false);setDraft(false)}},[front])
  useEffect(()=>{
    if (shown) engine.current?.resize()
    if (!front || searchOpen || multiline || snips || draft || !el.current) return
    // A dock can temporarily hide its panels while measuring a new split
    // or focus-mode layout. Wait for the first visible frame of this pane.
    const element=el.current
    const observer=new ResizeObserver(()=>{
      if (!element.offsetWidth || !element.offsetHeight) return
      observer.disconnect()
      focus()
    })
    observer.observe(element)
    return ()=>observer.disconnect()
  },[shown,front,full,searchOpen,multiline,snips,draft,open])
  useEffect(()=>{
    if (shown && setState?.isActive) select(tab.id)
  },[shown,setState?.isActive,tab.id,select])
  useEffect(()=>{
    if (searchOpen) engine.current?.find(query,true,sensitive,true)
  },[searchOpen,query,sensitive])
  useEffect(()=>{
    if (!menu) return
    function dismiss(e:Event) {
      if (!(e.target as Element)?.closest('.term-popup')) setMenu(null)
    }
    function key(e:KeyboardEvent) {if(e.key==='Escape')setMenu(null)}
    document.addEventListener('pointerdown',dismiss)
    document.addEventListener('keydown',key)
    return ()=>{document.removeEventListener('pointerdown',dismiss);document.removeEventListener('keydown',key)}
  },[menu])

  async function stop() {
    if (await confirm({title:'断开连接？',description:`即将断开 ${connection(target)}，保留此标签中的回滚记录。`,confirm:'断开连接',danger:true})) engine.current?.disconnect()
  }
  async function save(){
    if (await confirm({title:'导出终端文本',description:'缓冲区可能包含口令或敏感信息。请仅在受信设备上保存，不要分享未脱敏的内容。',confirm:'下载文本'})) engine.current?.saveText()
  }
  const searchNext=(forward:boolean)=>engine.current?.find(query,forward,sensitive)
  function key(data:string) {
    const term=engine.current?.terminal
    if (!term||!editable||term.options.disableStdin||!shown) return
    term.input(data,true)
    term.focus()
  }
  return <section className={cx('term-pane',front&&'front',bell&&'ring-bell',locked&&'input-locked')} style={{background:code.background}}
    aria-label={'终端 '+target.name} onPointerDown={()=>select(tab.id)} onFocusCapture={()=>select(tab.id)}>
    <div className="term-view" onContextMenu={e=>{
      if (e.shiftKey) return
      e.preventDefault()
      setMenu({x:Math.min(e.clientX,window.innerWidth-183),y:Math.min(e.clientY,window.innerHeight-180)})
    }}>
      <div className="xterm-root" ref={el} onKeyDownCapture={e=>{
        if (!control||e.key.length!==1)return
        const ascii=e.key.toUpperCase().charCodeAt(0)
        if (ascii>=64&&ascii<=95){e.preventDefault();e.stopPropagation();key(String.fromCharCode(ascii-64));setControl(false)}
      }}/>
      {searchOpen&&<div className="term-find" role="search">
        <Search/><input aria-label="搜索终端" ref={search} value={query} onChange={e=>setQuery(e.target.value)}
          onKeyDown={e=>{if(e.key==='Enter')searchNext(!e.shiftKey);if(e.key==='Escape'){e.stopPropagation();hideSearch()}}} placeholder="搜索终端输出"/>
        <span>{query ? results[0]+'/'+results[1] : ''}</span>
        <IconButton size="sm" label="区分大小写" icon={CaseSensitive} className={sensitive?'active':''} onClick={()=>setSensitive(!sensitive)}/>
        <IconButton size="sm" label="上一个匹配" icon={ChevronUp} onClick={()=>searchNext(false)}/>
        <IconButton size="sm" label="下一个匹配" icon={ChevronDown} onClick={()=>searchNext(true)}/>
        <IconButton size="sm" label="关闭搜索" icon={X} onClick={hideSearch}/>
      </div>}
      {phase==='connecting' && <div className="term-coming" role="status"><LoaderCircle className="spin"/>正在连接 {target.name}…</div>}
      {(phase==='recovering'||phase==='waiting')&&<div className="term-coming term-recovering" role="status">
        <LoaderCircle className="spin"/><span>{hint}</span>
        <Button size="sm" onClick={stop}>{phase==='waiting'?'断开连接':'停止恢复'}</Button>
      </div>}
      {disconnected && <div className="term-closed">
        <span>{hint || '连接已关闭'}</span>
        {!stale ? <Button size="sm" icon={RefreshCw} onClick={async()=>{if(await confirm({title:'新建 SSH 会话？',description:<>即将在 <b>{target.name}</b> 上打开新的 shell 并清空当前回滚记录。不会重放之前的命令。</>,confirm:'重新连接'}))engine.current?.connect()}}>重新连接</Button> :
          node && !node.disabled && <Button size="sm" icon={PlusSquare} onClick={()=>connect(node)}>使用新配置连接</Button>}
        <Button size="sm" variant="ghost" onClick={()=>close(tab)}>关闭</Button>
      </div>}
      {hasScrolled&&open&&<Button className="to-bottom" icon={ArrowDown} size="sm" onClick={()=>{engine.current?.terminal.scrollToBottom();focus()}}>回到底部</Button>}
      {menu&&<div className="dropdown term-popup" style={{left:menu.x,top:menu.y}} role="menu">
        {([['copy','复制选区',Copy],['paste','粘贴',Clipboard],['search','查找',Search],['duplicate','复制会话',PlusSquare]] as const).map(([id,label,Icon])=>
          <button key={id} disabled={id==='paste'&&!editable} role="menuitem" className="dropdown-item" onClick={()=>{setMenu(null);handleAction(id)}}><Icon/>{label}</button>)}
      </div>}
    </div>
    {editable&&<Keypad control={control} setControl={setControl} expanded={expanded} setExpanded={setExpanded}
      focus={focus} application={()=>!!engine.current?.terminal.modes.applicationCursorKeysMode} send={key}/>}
    <div className="term-foot">
      <span className="connection-label" title={connection(target)+(sessionID?' · 会话 '+sessionID.slice(0,8):'')}>
        <LockKeyhole className={'phase-'+phase}/><b className="truncate">{connection(target)}</b>
      </span>
      <span className="term-dim">{size.cols} × {size.rows}</span>
      {open&&network&&<NetworkStatus network={network} target={target} focus={focus}
        draft={editable&&!stale?()=>setDraft(true):undefined}/>}
      {gpu&&<span className="gpu-badge">WebGL</span>}
      <div className="grow"/>
      {open&&<IconButton size="sm" label={locked?'解锁终端输入':'锁定终端输入'} icon={locked?KeyboardOff:Keyboard} aria-pressed={locked} className="lock-input" onClick={toggleLock}/>}
      <IconButton size="sm" label="搜索终端输出" icon={Search} onClick={showSearch}/>
      <IconButton size="sm" label="常用命令" icon={FileCode2} disabled={!editable} onClick={()=>setSnips(true)}/>
      <Menu trigger={<Button variant="ghost" className="icon-btn" size="sm" aria-label="终端菜单" icon={Ellipsis}/>}>
        <Item icon={Copy} onClick={()=>handleAction('copy')}>复制选区</Item>
        <Item icon={Clipboard} disabled={!editable} onClick={()=>handleAction('paste')}>粘贴</Item>
        <Item icon={Keyboard} disabled={!editable} onClick={()=>{setExpanded(!expanded);setControl(false);focus()}}>{expanded?'收起辅助键盘':'打开辅助键盘'}</Item>
        <Item icon={SquarePen} disabled={!editable||stale} onClick={()=>setDraft(true)}>本地编辑单行</Item>
        <Item icon={Eraser} onClick={()=>{engine.current?.terminal.clear();focus()}}>清空回滚记录</Item>
        <Item icon={Download} onClick={save}>导出文本</Item>
        <MenuDivider/>
        <Item icon={Pencil} onClick={()=>rename(tab)}>重命名标签</Item>
        <Item icon={PlusSquare} disabled={stale} onClick={()=>handleAction('duplicate')}>新建同节点会话</Item>
        <Item icon={Columns2} disabled={stale} onClick={()=>handleAction('split')}>向右分屏</Item>
        {!stale&&<Item icon={FolderOpen} onClick={toggleFiles}>切换 SFTP 侧栏</Item>}
        {node && <Item icon={FolderOpen} onClick={()=>go('files',node)}>文件管理</Item>}
        <MenuDivider/>
        {open&&<Item icon={Power} danger onClick={stop}>断开连接</Item>}
        <Item icon={X} danger onClick={()=>close(tab)}>关闭标签</Item>
      </Menu>
    </div>
    {draft&&front&&editable&&!stale&&<LocalLine target={target} review={()=>engine.current?.review()} close={()=>setDraft(false)}/>}
    {!!multiline&&<Modal title="确认粘贴到终端" description={connection(target)} onClose={()=>setMultiline('')}>
      <Notice tone="warning">内容较长或含换行、制表符，粘贴后可能立即执行。请核对目标与完整内容。</Notice>
      <textarea className="text-area mono paste-preview" maxLength={128*1024} spellCheck={false} autoCorrect="off" value={multiline} aria-label="待粘贴内容" onChange={e=>setMultiline(e.target.value)}/>
      <Actions><Button onClick={()=>setMultiline('')}>取消</Button>
        <Button icon={Check} variant="primary" disabled={!editable} onClick={()=>{
          if (multiline.length<=128*1024&&!unsafePaste(multiline)) engine.current?.terminal.paste(multiline)
          else toast.error('已拦截不可见控制字符')
          setMultiline('')
        }}>确认粘贴</Button>
      </Actions>
    </Modal>}
    {snips&&editable&&<Commands target={target} close={()=>setSnips(false)} fill={text=>{
      if(!engine.current||engine.current.terminal.options.disableStdin||!validCommand(text)){toast.error('当前无法填入，请核对命令和连接状态');return}
      engine.current.terminal.paste(text)
      setSnips(false)
    }}/>}
  </section>
}
