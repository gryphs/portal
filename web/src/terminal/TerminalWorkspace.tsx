import { createContext, lazy, Suspense, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { Workspace as Dock, Separator, useWorkspaceRef, TabsetMaximizeButton, type TabNode, type WorkspaceNode } from 'react-resizable-panels'
import {
  BellRing, Check, ChevronDown, Columns2, CornerDownLeft, FolderOpen, Keyboard, KeyboardOff, LayoutPanelLeft, ListTree, Maximize, Minimize,
  PanelLeft, Plus, Rows2, Search, SendToBack, Server, Settings2, SquareTerminal, X,
} from 'lucide-react'
import { toast } from 'sonner'
import { canManage } from '../model'
import { useWorkspace, nodeSearch, type TermRequest } from '../workspace'
import { Button, Field, Loading, IconButton, Item, Menu, MenuDivider, Modal, SearchBox, Segments, Select, TextInput, Toggle, Actions, useConfirm } from '../ui'
import { address, connection, cx, remember, setting } from '../format'
import { preferences, savePreferences, type TerminalPrefs, type Phase, type Target } from './engine'
import { TerminalPane } from './TerminalPane'
import type { DirectoryHints } from './directory'
import { MultiFill, type Review } from './MultiFill'
import { QuickTerm, type QuickMode } from './QuickTerm'
import type { Terminal } from '@xterm/xterm'
import { Layouts } from './Layouts'
import { TransferButton } from '../operations/files/TransferHub'
import { LiveTerminals } from '../admin/LiveTerminals'
import './terminal.css'

const SftpPanel=lazy(()=>import('./SftpPanel'))

interface Props {
  request: TermRequest | null
  onRequestDone: ()=>void
  active: boolean
  full: boolean
  setFull: (v:boolean)=>void
  onCount: (v:number)=>void
}
type Tab = TabNode<Target>
interface Flags {locked?:boolean;activity?:'output'|'bell'|''}
interface PaneControls {terminal:Terminal;directories:(hostname?:string)=>DirectoryHints;review:()=>Review|undefined;fill:(text:string)=>boolean;focus:()=>void}
interface TerminalContext {
  toggleFiles:()=>void
  register:(id:string,controls:PaneControls)=>()=>void
  active:boolean
  full:boolean
  focused:string
  prefs:TerminalPrefs
  change:(changes:Partial<TerminalPrefs>)=>void
  select:(id:string)=>void
  mark:(id:string,changes:Flags)=>void
  status:(id:string,phase:Phase,session?:string)=>void
  close:(tab:Tab)=>void
  rename:(tab:Tab)=>void
}
const PaneContext = createContext<TerminalContext | null>(null)
export const useTerm = () => useContext(PaneContext)!
function flatten(node:WorkspaceNode<Target>):Tab[] {
  return node.type === 'tabset' ? node.tabs : node.children.flatMap(flatten)
}
function tabsetFor(node:WorkspaceNode<Target>,tabID:string):string|undefined {
  if(node.type==='tabset')return node.tabs.some(t=>t.id===tabID)?node.id:undefined
  for(const child of node.children){
    const id=tabsetFor(child,tabID)
    if(id)return id
  }
}
function selectedTabs(node:WorkspaceNode<Target>):string[] {
  return node.type==='tabset'?[node.selectedId || node.tabs[0]?.id].filter(Boolean):node.children.flatMap(selectedTabs)
}
const initial = {version:1 as const,root:{type:'tabset' as const,id:'root',tabs:[]}}
const renderPane = (tab:Tab) => <TerminalPane tab={tab}/>
const names: Record<Phase,string> = { connecting:'正在连接',waiting:'正在检测网络，输入已暂停',recovering:'正在恢复原会话',open:'已连接',closed:'已断开',error:'连接失败' }

export default function TerminalWorkspace({request,onRequestDone,active,full,setFull,onCount}:Props) {
  const {hosts,connect,pick,choose}=useWorkspace()
  const ref = useWorkspaceRef<Target>()
  const [tabs,setTabs] = useState<Tab[]>([])
  const [focused,setFocused]=useState('')
  const [phases,setPhases] = useState<Record<string,Phase>>({})
  const [flags,setFlags]=useState<Record<string,Flags>>({})
  const mark=useCallback((id:string,patch:Flags)=>{
    setFlags(old=>({...old,[id]:{...old[id],...patch}}))
  },[])
  const [rail,setRail]=useState(desktopRail)
  useEffect(()=>{
    const media=window.matchMedia('(max-width: 950px)')
    const update=()=>setRail(desktopRail())
    media.addEventListener('change',update)
    return ()=>media.removeEventListener('change',update)
  },[])
  const [prefs,setPrefs]=useState(preferences)
  const [files,setFiles]=useState(false)
  const directories=useRef(new Map<string,string>())
  const latestTab=useRef(new Map<string,string>())
  const controls=useRef(new Map<string,PaneControls>())
  const register=useCallback((id:string,c:PaneControls)=>{
    controls.current.set(id,c)
    return ()=>{controls.current.delete(id)}
  },[])
  const toggleFiles=useCallback(()=>setFiles(v=>!v),[])
  const [quick,setQuick]=useState<QuickMode|null>(null)
  const sources=useCallback((ids:string[])=>ids.flatMap(id=>{
    const term=controls.current.get(id)
    return term?[{id,terminal:term.terminal}]:[]
  }),[])
  const [multi,setMulti]=useState(false)
  const [config,setConfig]=useState(false)
  const [keys,setKeys]=useState(false)
  const [layouts,setLayouts]=useState(false)
  const [connections,setConnections]=useState(false)
  const sessions=useRef(new Map<string,string>())
  const [renaming,setRenaming]=useState<Tab | null>(null)
  const [newName,setNewName]=useState('')
  const requestId = useRef('')
  const confirm=useConfirm()
  const current=tabs.find(t=>t.id===focused) || tabs[0]
  const node=hosts.find(h=>h.id===current?.data.id)
  const freshNode=!!node&&node.revision===current?.data.revision&&!node.disabled
  const filesOpen=files&&freshNode
  const original=current&&sessions.current.get(current.id)
  function closeFiles(){
    setFiles(false)
    if(current)controls.current.get(current.id)?.focus()
  }
  const openCount=tabs.filter(t=>phases[t.id]==='open').length
  const add=()=>pick(h=>connect(h),true)
  const split=(side:'right'|'bottom')=>pick(h=>connect(h,side),true)
  const change=useCallback((input:Partial<TerminalPrefs>)=>{
    setPrefs(p=>{
      const next={...p,...input}
      if (input.fontSize) next.fontSize=Math.max(10,Math.min(24,input.fontSize))
      savePreferences(next)
      return next
    })
  },[])
  useEffect(()=>{
    if (!active||!request||!ref.current||request.id===requestId.current) return
    const dock=ref.current
    requestId.current=request.id
    if (tabs.length>=16) { toast.error('最多同时打开 16 个终端标签');onRequestDone();return }
    const {id,name,address,port,user,revision,fingerprint}=request.node
    const tab:Tab={id:request.id,title:name,data:{id,name,address,port,user,revision,fingerprint}}
    const model=dock.getModel()
    const group=tabsetFor(model.root,focused)||dock.getActiveTabsetId()||(model.root.type==='tabset'?model.root.id:undefined)
    if (request.side && dock.getModel().maximizedTabsetId) dock.restoreTabset()
    const ok=dock.addTab(tab, group && tabs.length && request.side
      ? {target:{tabsetId:group,region:request.side},select:true}
      : {tabsetId:group,select:true})
    if (ok) setFocused(tab.id)
    else toast.error('当前布局没有足够的分屏空间，请尝试新标签')
    onRequestDone()
  },[request,active,ref,onRequestDone,tabs.length,focused])
  const select=useCallback((id:string)=>{setFocused(id)},[])
  useEffect(()=>{
    if (active && node){
      choose(node)
      if(current)latestTab.current.set(node.id,current.id)
    }
  },[active,current?.id,node?.id])
  const status=useCallback((id:string,phase:Phase,session?:string)=>{
    if(session)sessions.current.set(id,session)
    else sessions.current.delete(id)
    setPhases(old=>old[id]===phase?old:{...old,[id]:phase})
  },[])
  const close=useCallback(async (tab:Tab)=>{
    if (['open','waiting','recovering'].includes(phases[tab.id]) && !await confirm({title:'关闭 SSH 会话？',description:<>即将断开 <b>{tab.title}</b> 与 <code>{connection(tab.data)}</code> 的连接。未保存的工作可能丢失。</>,danger:true,confirm:'关闭会话'})) return
    ref.current?.closeTab(tab.id)
  },[confirm,phases,ref])
  const rename=useCallback((tab:Tab)=>{setNewName(tab.title || tab.data.name);setRenaming(tab)},[])
  const context=useMemo(()=>({active,full,focused,prefs,change,select,status,mark,close,rename,toggleFiles,register}),[active,full,focused,prefs,change,select,status,mark,close,rename,toggleFiles,register])

  function activate(id:string) {
    const dock=ref.current
    const model=dock?.getModel()
    if(model?.maximizedTabsetId&&tabsetFor(model.root,id)!==model.maximizedTabsetId)dock?.restoreTabset()
    dock?.selectTab(id)
    setFocused(id)
  }
  function finishQuick(id?:string,reveal?:()=>boolean){
    setQuick(null)
    if(id)activate(id)
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(reveal&&!reveal())toast.info('原输出已移动或发生改变，请重新查找')
      controls.current.get(id||focused)?.focus()
    }))
  }
  function restore(root:WorkspaceNode<Target>,append:boolean){
    const dock=ref.current
    if (!dock)throw new Error('工作台尚未准备好')
    const added=flatten(root)
    if(append){
      const current=dock.getModel()
      if(flatten(current.root).length+added.length>16)throw new Error('最多同时打开 16 个终端标签')
      const target=tabsetFor(current.root,focused)||dock.getActiveTabsetId()
      for (const tab of added){
        if(!dock.addTab(tab,{tabsetId:target,select:true}))throw new Error('布局空间不足，部分标签未能添加')
      }
      setFocused(added.at(-1)!.id)
    }else{
      const model=dock.setModel({version:1,root})
      setTabs(flatten(model.root))
      setFocused(selectedTabs(model.root)[0]||'')
    }
  }
  useEffect(()=>{
    if (!active) return
    function key(e:KeyboardEvent) {
      if (document.querySelector('[role=dialog]') || e.isComposing) return
      if(e.altKey&&e.shiftKey&&!e.ctrlKey&&tabs.length){
        if(e.key.toLowerCase()==='p'||e.key.toLowerCase()==='g'){
          e.preventDefault();setQuick(e.key.toLowerCase()==='g'?'output':'tabs');return
        }
        if(e.key.toLowerCase()==='m'&&tabs.length>=2){e.preventDefault();setMulti(true);return}
        if(e.key.toLowerCase()==='e'&&freshNode){e.preventDefault();toggleFiles();return}
        if(e.key.toLowerCase()==='f'){e.preventDefault();setFull(!full);return}
        if(e.key==='ArrowLeft'||e.key==='ArrowRight'){
          e.preventDefault()
          const pos=Math.max(0,tabs.findIndex(t=>t.id===focused))
          activate(tabs[(pos+(e.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length].id)
          return
        }
      }
      if (e.altKey && !e.ctrlKey && !e.shiftKey && /^[1-9]$/.test(e.key) && tabs[Number(e.key)-1]) {
        e.preventDefault()
        activate(tabs[Number(e.key)-1].id)
      }
      if (e.altKey && !e.ctrlKey && !e.shiftKey && e.key.toLowerCase()==='t') {
        e.preventDefault()
        add()
      }
    }
    window.addEventListener('keydown',key)
    return ()=>window.removeEventListener('keydown',key)
  },[active,tabs,pick,focused,full,setFull,freshNode,toggleFiles])
  useEffect(()=>{
    onCount(tabs.length)
    if(!tabs.length)setFiles(false)
    for(const [id,tab] of latestTab.current)if(!tabs.some(t=>t.id===tab))latestTab.current.delete(id)
    for(const id of directories.current.keys())if(!tabs.some(t=>t.id===id))directories.current.delete(id)
    for (const id of sessions.current.keys())if(!tabs.some(t=>t.id===id))sessions.current.delete(id)
    setFlags(p=>Object.fromEntries(tabs.filter(t=>p[t.id]).map(t=>[t.id,p[t.id]])))
    setPhases(p=>Object.fromEntries(tabs.filter(t=>p[t.id]).map(t=>[t.id,p[t.id]])))
  },[tabs,onCount])

  return <PaneContext.Provider value={context}>
    <div className={cx('workbench',rail && !full && !filesOpen && 'show-rail',filesOpen&&'show-files')}>
      <div className="workbar">
        <div className="inline">
          {!full && <IconButton icon={PanelLeft} label={rail&&!filesOpen?'收起节点列表':'显示节点列表'} className={cx('term-rail-toggle',rail&&!filesOpen&&'active')}
            onClick={()=>{const visible=filesOpen||!rail;setFiles(false);if(window.innerWidth>950)remember('term.rail',visible?'yes':'no');setRail(visible)}}/>}
          <Button icon={Plus} size="sm" variant="primary" onClick={add}>新建连接</Button>
          {tabs.length>0 && <Menu align="start" trigger={<Button size="sm" variant="ghost" icon={SquareTerminal} className="session-chooser" aria-label="切换终端">{openCount}/{tabs.length}<ChevronDown/></Button>}>
            <Item icon={Search} onClick={()=>setQuick('tabs')}>快速切换与查找<kbd>Alt ⇧ P</kbd></Item>
            {tabs.length>1&&<Item icon={SendToBack} onClick={()=>setMulti(true)}>多终端填入<kbd>Alt ⇧ M</kbd></Item>}
            <MenuDivider/>
            {tabs.map((tab,i)=><Item key={tab.id} icon={current?.id===tab.id?Check:SquareTerminal} onClick={()=>activate(tab.id)}>
              <span className="truncate">{tab.title}</span>{i<9&&<kbd>Alt {i+1}</kbd>}
            </Item>)}
            <MenuDivider/>
            <Item icon={ListTree} onClick={()=>setConnections(true)}>管理在线终端</Item>
          </Menu>}
        </div>
        <div className="inline workbar-right">
          {!!tabs.length && <>
            {tabs.length>1&&<IconButton icon={SendToBack} label="多终端填入" className="hide-mobile" onClick={()=>setMulti(true)}/>}
            <IconButton icon={Search} label="查找全部终端输出" className="hide-mobile" onClick={()=>setQuick('output')}/>
            <IconButton icon={Columns2} label="向右分屏" onClick={()=>split('right')} className="split-wide"/>
            <IconButton icon={Rows2} label="向下分屏" onClick={()=>split('bottom')}/>
            {freshNode&&<IconButton icon={FolderOpen} label={filesOpen?'收起 SFTP 侧栏':'打开 SFTP 侧栏'} aria-pressed={filesOpen} className={cx('files-toggle',filesOpen&&'active')} onClick={filesOpen?closeFiles:toggleFiles}/>}
            <i className="top-divider"/>
          </>}
          {full&&<TransferButton/>}
          <IconButton icon={LayoutPanelLeft} label="SSH 工作区" onClick={()=>setLayouts(true)}/>
          <IconButton icon={Keyboard} label="终端快捷键" className="hide-mobile" onClick={()=>setKeys(true)}/>
          <IconButton icon={Settings2} label="终端外观" onClick={()=>setConfig(true)}/>
          <IconButton icon={full?Minimize:Maximize} label={full?'退出专注模式':'专注模式'} onClick={()=>setFull(!full)}/>
        </div>
      </div>
      <div className="term-split">
        {rail && !full && !filesOpen && <NodeRail activeID={node?.id} tabs={tabs} focused={focused} latest={latestTab.current} phases={phases}
          onSelect={id=>{activate(id);controls.current.get(id)?.focus()}} onClose={()=>setRail(false)}/>}
        <div className="dock-frame">
          <Dock<Target> id="portal-terminals" className="term-dock" workspaceRef={ref} defaultModel={initial}
            hiddenTabBehavior="keep-mounted" disableDragBetweenApps tabRemovalSelectionBehavior="recent"
            tabsetMinWidth="230px" tabsetMinHeight="145px"
            classNames={{
              header:'dock-head',tabList:'dock-tabs',tab:'dock-tab',tabset:(_,s)=>cx('dock-group',s.isActive&&'active'),
              tabContent:'dock-content',toolbar:'dock-toolbar',tabPanels:'dock-panels',dragPreview:'dock-preview',dropIndicator:'dock-drop',
            }}
            onBeforeModelChange={({reason,removedTabs})=>{
              if (reason==='close' && removedTabs.length) { void close(removedTabs[0]);return false }
            }}
            onModelChanged={model=>{
              const list=flatten(model.root)
              setTabs(list)
              const visible=selectedTabs(model.root)
              setFocused(id=>visible.includes(id)?id:visible[0] || '')
            }}
            renderTab={(tab,props)=><div {...props} onClickCapture={e=>{if (!(e.target as Element).closest('.tab-close')) select(tab.id)}} title={connection(tab.data)} onDoubleClick={()=>rename(tab)}>
              <span className={cx('dot','phase-'+(phases[tab.id]||'connecting'))} title={names[phases[tab.id]||'connecting']}/>
              {flags[tab.id]?.locked&&<KeyboardOff className="tab-locked" aria-label="输入已锁定"/>}
              <span className={cx('tab-title truncate',flags[tab.id]?.activity&&'has-output')}>{tab.title}</span>
              {flags[tab.id]?.activity==='bell'?<BellRing className="tab-bell" aria-label="终端响铃"/>:
                flags[tab.id]?.activity==='output'&&<i className="tab-activity" aria-label="有新输出"/>}
              <button type="button" className="tab-close" aria-label={'关闭 '+tab.title} onPointerDown={e=>e.stopPropagation()} onClick={e=>{e.stopPropagation();void close(tab)}}><X/></button>
            </div>}
            renderTabsetToolbar={()=>tabs.length>0?<>
              <button type="button" aria-label="添加终端标签" title="添加终端标签" onClick={add}><Plus/></button>
              <TabsetMaximizeButton title={s=>s.isMaximized?'恢复分屏':'最大化窗格'}>{s=>s.isMaximized?<Minimize/>:<Maximize/>}</TabsetMaximizeButton>
            </>:null}
            renderTabContent={renderPane}
            renderSeparator={orientation=><Separator className={cx('dock-divider',orientation)}/>}
            renderEmptyTabset={()=><Welcome onKeys={()=>setKeys(true)}/>}
          />
        </div>
        {filesOpen&&node&&current&&active&&<Suspense fallback={<Loading/>}>
          <SftpPanel key={current.id} node={node} directory={directories.current.get(current.id)||'/'}
            hints={()=>controls.current.get(current.id)?.directories(node.state.current?.hostname)??{}}
            close={closeFiles} remember={path=>directories.current.set(current.id,path)}
            editable={phases[current.id]==='open'&&!flags[current.id]?.locked&&focused===current.id}
            insert={text=>{
              if(!original||sessions.current.get(current.id)!==original)return false
              return controls.current.get(current.id)?.fill(text)??false
            }}/>
        </Suspense>}
      </div>
      {multi&&active&&<MultiFill tabs={tabs} phases={phases} flags={flags} review={id=>controls.current.get(id)?.review()}
        close={()=>{setMulti(false);requestAnimationFrame(()=>controls.current.get(focused)?.focus())}}/>}
      {quick&&<QuickTerm initial={quick} tabs={tabs} phases={phases} flags={flags} current={focused} sources={sources} close={()=>finishQuick()} choose={finishQuick}/>}
      {connections&&<Modal wide title="终端管理" description="仅展示连接信息，管理员可以单独断开指定的终端。" onClose={()=>setConnections(false)}>
        <LiveTerminals switchTo={id=>{
          const tab=tabs.find(t=>sessions.current.get(t.id)===id)
          if(!tab){toast.info('此终端在其他浏览器窗口中，或连接已结束');return}
          setConnections(false);activate(tab.id)
        }}/>
      </Modal>}
      {layouts&&ref.current&&<Layouts current={ref.current.getModel().root} close={()=>setLayouts(false)} restore={restore}/>}
      {config&&<TerminalSettings onClose={()=>setConfig(false)} onKeys={()=>{setConfig(false);setKeys(true)}}/>}
      {keys&&<ShortcutDialog onClose={()=>setKeys(false)}/>}
      {renaming&&<Modal title="重命名终端标签" description={connection(renaming.data)} onClose={()=>setRenaming(null)}>
        <form onSubmit={e=>{e.preventDefault();if(newName.trim()){ref.current?.updateTab(renaming.id,{title:newName.trim()});setRenaming(null)}}}>
          <Field label="显示名称"><TextInput autoFocus required value={newName} maxLength={40} onFocus={e=>e.target.select()} onChange={e=>setNewName(e.target.value)}/></Field>
          <Actions><Button onClick={()=>setRenaming(null)}>取消</Button><Button type="submit" variant="primary" disabled={!newName.trim()}>保存</Button></Actions>
        </form>
      </Modal>}
    </div>
  </PaneContext.Provider>
}

function desktopRail(){
  return window.innerWidth>950&&setting('term.rail',window.innerWidth>1180?'yes':'no')==='yes'
}

function NodeRail({activeID,onClose,tabs,focused,latest,phases,onSelect}:{
  activeID?:string;onClose:()=>void;tabs:Tab[];focused:string;latest:Map<string,string>;phases:Record<string,Phase>;onSelect:(id:string)=>void
}) {
  const {hosts,me,connect,edit}=useWorkspace()
  const [q,setQ]=useState('')
  const [fold,setFold]=useState<string[]>([])
  const groups=new Map<string,typeof hosts>()
  const needle=q.toLowerCase().trim()
  for(const h of hosts){
    if(!canManage(me.profile,h.id)||needle&&!nodeSearch(h).includes(needle))continue
    const list=groups.get(h.group)
    if(list)list.push(h)
    else groups.set(h.group,[h])
  }
  const foldMobile=()=>{if(innerWidth<=950)onClose()}
  return <aside className="node-rail">
    <div className="rail-caption"><span>节点连接</span>{me.profile.role==='admin' && <IconButton size="sm" label="添加节点" icon={Plus} onClick={()=>edit()}/>}
      <IconButton className="rail-close" icon={X} size="sm" label="关闭列表" onClick={onClose}/></div>
    <SearchBox value={q} onChange={setQ} placeholder="搜索节点"/>
    <div className="rail-groups">{Array.from(groups,([group,list])=>
      <div className="rail-group" key={group}>
        <button type="button" className="rail-label" aria-expanded={!fold.includes(group)} onClick={()=>setFold(old=>old.includes(group)?old.filter(v=>v!==group):[...old,group])}>
          <ChevronDown/><span className="truncate">{group||'未分组'}</span><small>{list.length}</small>
        </button>
        {!fold.includes(group)&&list.map(h=>{
          const sessions=tabs.filter(t=>t.data.id===h.id&&t.data.revision===h.revision&&!['closed','error'].includes(phases[t.id]))
          const here=sessions.findIndex(t=>t.id===focused)
          const target=here>=0?sessions[(here+1)%sessions.length]:sessions.find(t=>t.id===latest.get(h.id))||sessions[0]
          const action=target?(here>=0&&sessions.length>1?'切换到下一个终端':'切换终端'):'连接'
          return <div key={h.id} className={cx('rail-entry',activeID===h.id&&'current')}>
            <button type="button" className="rail-host" disabled={h.disabled} title={action+' · '+connection(h)} aria-label={action+' '+h.name}
              onClick={()=>{if(target)onSelect(target.id);else connect(h);foldMobile()}}>
              <Server/><span className="min-zero"><b className="truncate">{h.name}</b><small className="truncate">{address(h)}</small></span>
              {sessions.length>0?<em>{sessions.length}</em>:<i className={'dot status-'+h.state.status}/>}
            </button>
            {sessions.length>0&&<IconButton size="sm" label={'新建终端 '+h.name} disabled={h.disabled} icon={Plus} onClick={()=>{connect(h);foldMobile()}}/>}
          </div>
        })}
      </div>
    )}{!groups.size&&<p className="muted small">{q?'没有匹配节点':'暂无可连接的节点'}</p>}</div>
  </aside>
}

function Welcome({onKeys}:{onKeys:()=>void}) {
  const {hosts,pick,connect,edit,me}=useWorkspace()
  const available=hosts.filter(h=>!h.disabled&&canManage(me.profile,h.id))
  return <div className="terminal-welcome">
    <div className="terminal-welcome-art">
      <div className="mock-window">
        <div><i/><i/><i/></div>
        <p><span>❯</span> ssh <i/></p>
      </div>
    </div>
    <h2>SSH 工作台</h2>
    <p>{available.length?'从多个节点打开终端，拖动标签可自由分屏。':'选择可用的 Linux 节点，在浏览器里打开交互式终端。'}</p>
    <div className="welcome-nodes">
      {available.slice(0,3).map(h=><button key={h.id} type="button" onClick={()=>connect(h)}>
        <Server/><b className="truncate">{h.name}</b><span className="mono truncate">{address(h)}</span><CornerDownLeft/>
      </button>)}
    </div>
    <div className="actions">
      {available.length?<Button icon={Plus} variant="primary" onClick={()=>pick(h=>connect(h),true)}>新建连接</Button>:
        me.profile.role==='admin' && <Button variant="primary" icon={Plus} onClick={()=>edit()}>添加节点</Button>}
      <Button icon={Keyboard} variant="ghost" onClick={onKeys}>快捷键</Button>
    </div>
  </div>
}

function TerminalSettings({onClose,onKeys}:{onClose:()=>void;onKeys:()=>void}) {
  const {prefs,change}=useTerm()
  return <Modal title="终端外观" description="设置将应用到此浏览器中的所有终端。" onClose={onClose}>
    <div className="term-settings">
      <div><span>配色</span><Segments<TerminalPrefs['palette']> label="终端配色" value={prefs.palette} options={[['midnight','深海'],['graphite','石墨'],['paper','纸白']]} onChange={palette=>change({palette})}/></div>
      <div><span>字号</span><Select label="字号" value={String(prefs.fontSize)} choices={Array.from({length:15},(_,i)=>[String(i+10),(i+10)+' px'])} onChange={v=>change({fontSize:Number(v)})}/></div>
      <div><span>光标样式</span><Segments<TerminalPrefs['cursor']> label="光标样式" value={prefs.cursor} options={[['block','方块'],['bar','竖线'],['underline','下划线']]} onChange={cursor=>change({cursor})}/></div>
      <div><span>光标闪烁</span><Toggle label="光标闪烁" checked={prefs.blink} onChange={blink=>change({blink})}/></div>
      <div><span>回滚缓冲区</span><Select label="回滚缓冲区" value={String(prefs.scrollback)} choices={[1000,5000,10000,20000].map(n=>[String(n),n.toLocaleString()+' 行'])} onChange={v=>change({scrollback:Number(v)})}/></div>
      <div><span>短时断线保护<small>对新连接生效，断网后最多保留原终端 45 秒。关闭页面无法接回。</small></span><Toggle label="短时断线保护" checked={prefs.protect} onChange={protect=>change({protect})}/></div>
      <div><span>WebGL 硬件加速<small>不可用时自动使用标准渲染</small></span><Toggle label="WebGL 硬件加速" checked={prefs.webgl} onChange={webgl=>change({webgl})}/></div>
    </div>
    <Actions><Button icon={Keyboard} variant="ghost" onClick={onKeys}>快捷键</Button><Button variant="primary" onClick={onClose}>完成</Button></Actions>
  </Modal>
}

function ShortcutDialog({onClose}:{onClose:()=>void}) {
  return <Modal title="终端快捷键" onClose={onClose}>
    <div className="shortcut-list">
      {[['新建连接','Alt T'],['快速切换与查找','Alt Shift P'],['查找全部输出','Alt Shift G'],['多终端填入','Alt Shift M'],['切换标签','Alt 1–9'],['上一个 / 下一个','Alt Shift ← / →'],['锁定或解锁当前输入','Alt Shift L'],['专注模式','Alt Shift F'],['SFTP 侧栏','Alt Shift E'],['复制选区','Ctrl Shift C'],['粘贴','Ctrl Shift V'],['搜索缓冲区','Ctrl Shift F'],['常用命令','Alt Shift S'],['本地编辑单行','Alt Shift I'],['当前节点新标签','Alt Shift T'],['当前节点右分屏','Alt Shift D'],['关闭终端','Alt Shift W'],['放大 / 缩小 / 重置','Ctrl + / - / 0'],['快速访问','Ctrl Shift K']].map(([label,keys])=><div key={label}>
        <span>{label}</span><div>{keys.split(' ').map((k,i)=>k==='/'?<span key={i}>/</span>:<kbd key={i}>{k}</kbd>)}</div>
      </div>)}
    </div>
    <p className="muted small">双击标签重命名。拖到面板边缘可分屏，拖回标签栏可合并。Ctrl+C 仍发送终端中断信号。</p>
    <Actions><Button onClick={onClose}>关闭</Button></Actions>
  </Modal>
}
