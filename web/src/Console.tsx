import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Command } from 'cmdk'
import {
  Activity, ArrowRight, BellRing, Boxes, ChevronDown, ChevronRight, CircleCheck, Command as CommandIcon,
  FileClock, FolderClosed, HardDrive, History, LayoutDashboard, LogOut, Menu as MenuIcon,
  PanelLeftClose, PanelLeftOpen, Sun, Moon, Plus, Search, Server, Settings2, ShieldCheck, SquareTerminal, UsersRound,
  BrickWall, Network, X, type LucideIcon,
} from 'lucide-react'
import { toast } from 'sonner'
import { api, message, queries, remove } from './api'
import { Brand, ThemeToggle } from './auth'
import { address, cx, platformKey, remember, setting, title } from './format'
import { canManage, roleNames, type Host, type Page, type Session } from './model'
import { Button, Empty, ErrorState, IconButton, Item, Loading, Menu, MenuDivider, Modal, Status, Tip, useConfirm } from './ui'
import { hostPages, nodeSearch, pageNames, Workspace, useWorkspace, type LocationInfo, type TermRequest } from './workspace'
import { useAlertSummary } from './alerts/data'
import { WriteApprovalProvider } from './operations/WriteApproval'
import { DiskSessions } from './operations/diskSession'
import { Transfers } from './operations/files/queue'
import { TransferButton, TransferHub } from './operations/files/TransferHub'
import { HostForm } from './nodes/HostForm'
import { NodeList } from './nodes/NodeList'
import '@fontsource-variable/noto-sans-sc/index.css'
import './console.css'

const Alerts=lazy(()=>import('./alerts/Alerts'))
const Dashboard = lazy(() => import('./nodes/Dashboard'))
const TerminalWorkspace = lazy(() => import('./terminal/TerminalWorkspace'))
const Operations = lazy(() => import('./operations/Operations'))
const Administration = lazy(() => import('./admin/Administration'))

const icons: Record<Page,LucideIcon> = {
  overview: LayoutDashboard, hosts: Server, alerts:BellRing, detail: Activity, terminal: SquareTerminal,
  files: FolderClosed, disk: HardDrive, services: Boxes, processes: Activity,
  logs: FileClock, network: Network, security: ShieldCheck, firewall: BrickWall, members: UsersRound,
  audit: History, settings: Settings2,
}
const navigation: [string, Page[]][] = [
  ['工作空间', ['overview','hosts','terminal','alerts']],
  ['节点工具', ['files','disk','services','processes','logs','network','security','firewall']],
  ['平台管理', ['members','audit','settings']],
]
function visible(page:Page, session:Session) {
  if (page === 'members' || page === 'audit') return session.profile.role === 'admin'
  if (['terminal','files','disk','services','processes','logs','network','security','firewall'].includes(page)) return session.profile.role !== 'viewer'
  return true
}
function readLocation(): LocationInfo {
  const [name,id] = location.hash.slice(1).split('/')
  const page = Object.hasOwn(pageNames,name) ? name as Page : 'overview'
  return { page, id: (hostPages.includes(page) && /^[A-Z2-7]+$/.test(id)) ? id : undefined }
}

interface ConsoleProps {
  session: Session
  light: boolean
  toggle: () => void
  logout: () => Promise<void>
  signedOut: () => void
  showRecovery: (codes:string[])=>void
}
type Switcher = { choose?: (node:Host)=>void; activeOnly?: boolean; commands?: boolean }
export function Console({ session: me, light, toggle, logout, signedOut, showRecovery }: ConsoleProps) {
  const [screen,setScreen] = useState(readLocation)
  const [dashboardGroup,setDashboardGroup]=useState<string>()
  const [selectedID,setSelectedID] = useState(screen.id)
  const [collapsed,setCollapsed] = useState(() => setting('compact','0') === '1')
  const [mobile,setMobile] = useState(false)
  const [picker,setPicker] = useState<Switcher | null>(null)
  const [form,setForm] = useState<{node?: Host; rotate?: boolean} | null>(null)
  const [termRequests,setTermRequests] = useState<TermRequest[]>([])
  const [termCount,setTermCount] = useState(0)
  const [termStarted,setTermStarted] = useState(screen.page === 'terminal')
  const [transfers]=useState(()=>new Transfers(me.id))
  const [disks]=useState(()=>new DiskSessions(me.id))
  useEffect(disks.connect,[disks])
  const [full,setFull] = useState(false)
  const scroll = useRef<HTMLDivElement>(null)
  const confirm = useConfirm()
  const fleet = useQuery({
    queryKey: ['hosts'],
    queryFn: ({signal}) => api<Host[]>('hosts',{signal}),
    refetchInterval: data => data.state.data?.some(h=>h.state.status==='pending') ? 2200 : 20_000,
  })
  const alarms=useAlertSummary()
  const pendingAlerts=alarms.data?.pending??0
  const hosts = useMemo(() => fleet.data || [], [fleet.data])
  const highRiskHosts = hosts.filter(h=>h.security?.level==='high'&&!h.security.stale).length
  useEffect(()=>{
    if(!fleet.isSuccess)return
    const allowed=hosts.filter(h=>canManage(me.profile,h.id))
    transfers.reconcile(allowed)
    disks.reconcile(allowed)
  },[transfers,disks,fleet.isSuccess,hosts,me.profile])
  useEffect(()=>{
    window.addEventListener('pagehide',transfers.reset)
    return ()=>{window.removeEventListener('pagehide',transfers.reset);transfers.reset()}
  },[transfers])
  const selected = hosts.find(h => h.id === (screen.id || selectedID)) || (screen.id ? undefined : hosts[0])
  const page = screen.page
  const isTerm = page==='terminal' && visible(page,me)
  const isHostTool = hostPages.includes(page)
  const refresh = useCallback(() => {
    void queries.invalidateQueries({queryKey:['hosts']})
    void queries.invalidateQueries({queryKey:['host']})
  }, [])
  const go = useCallback((next: Page, host?: Host, target?: string, group?:string) => {
    if (!visible(next, me)) return
    const node = host || selected
    if (node) setSelectedID(node.id)
    const id = hostPages.includes(next) ? node?.id : undefined
    const hash = '#' + next + (id ? '/' + id : '')
    if (location.hash !== hash) history.pushState(null,'',hash)
    setScreen({page:next,id,target,group})
    setMobile(false)
    setPicker(null)
    if (next==='terminal') setTermStarted(true)
    if (next!=='terminal') setFull(false)
  }, [selected,me])
  const choose = useCallback((h:Host) => {
    setSelectedID(h.id)
    if (hostPages.includes(page)) go(page,h)
  }, [page,go])
  const connect = useCallback((node:Host, side?:TermRequest['side']) => {
    if (!canManage(me.profile,node.id) || node.disabled) {
      toast.error(node.disabled ? '该节点已暂停连接' : '没有该节点的终端权限')
      return
    }
    const id=crypto.randomUUID()
    setTermRequests(q=>[...q,{node,side,id}])
    go('terminal',node)
  }, [go,me.profile])
  const openMany = useCallback((nodes:Host[])=>{
    const allowed = nodes.filter(h=>canManage(me.profile,h.id)&&!h.disabled).slice(0,4)
    if (!allowed.length) return
    const requests=allowed.map(node=>({node,id:crypto.randomUUID()}))
    setTermRequests(q=>[...q,...requests])
    go('terminal',allowed[0])
  },[go,me.profile])
  const attemptLogout = useCallback(async () => {
    const pending=transfers.count()
    const detail=[termCount?'关闭 '+termCount+' 个终端标签':'',pending?'中止 '+pending+' 个传输任务':''].filter(Boolean).join('，')
    if(detail&&!await confirm({title:'退出登录？',description:'将'+detail+'，未保存的工作可能丢失。',confirm:'退出登录',danger:true}))return
    transfers.reset()
    await logout()
  }, [confirm,logout,termCount,transfers])
  const removeHost = async (node:Host) => {
    if (!await confirm({ title:'移除节点',description:<>移除 <strong>{node.name}</strong> 会关闭它的所有连接，并删除 Portal 保存的凭据。服务器上的文件和系统配置保持不变。</>, match:node.name,confirm:'移除节点',danger:true })) return
    try {
      await remove('hosts/'+node.id,{revision:node.revision})
      refresh()
      if (selectedID===node.id) setSelectedID(undefined)
      if (screen.id===node.id) go('hosts')
      toast.success('已移除 '+node.name)
    } catch (err) { toast.error(message(err)) }
  }
  useEffect(() => {
    function back() {
      const current = readLocation()
      setScreen(current)
      setMobile(false)
      if (current.id) setSelectedID(current.id)
      if (current.page==='terminal') setTermStarted(true)
      else setFull(false)
    }
    window.addEventListener('popstate',back)
    return () => window.removeEventListener('popstate',back)
  }, [])
  useEffect(() => {
    title((isHostTool && selected ? selected.name+' · ' : '')+pageNames[page])
    scroll.current?.scrollTo(0,0)
  }, [page,screen.id,isHostTool,selected?.name])
  useEffect(() => {
    const key = (e:KeyboardEvent) => {
      if (e.key==='Escape') {
        if (mobile) {setMobile(false);return}
        if (full && !(e.target as Element)?.closest('.xterm') && !document.querySelector('[role=dialog]')) setFull(false)
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase()==='k') {
        if (isTerm && !e.shiftKey && !e.metaKey && (e.target as Element)?.closest('.xterm')) return
        if (document.querySelector('[role=dialog]') && !picker) return
        e.preventDefault()
        setPicker(value => value ? null : {commands:true})
      }
    }
    document.addEventListener('keydown',key)
    return () => document.removeEventListener('keydown',key)
  }, [mobile, full, picker, isTerm])
  useEffect(() => {
    const block = (e:BeforeUnloadEvent) => {
      if(termCount||transfers.count()){e.preventDefault();e.returnValue=true}
    }
    window.addEventListener('beforeunload',block)
    return () => window.removeEventListener('beforeunload',block)
  }, [termCount,transfers])
  return <Workspace.Provider value={{
    me, hosts, transfers, disks, selected, dashboardGroup,setDashboardGroup,location:screen, refreshing:fleet.isFetching, loading:fleet.isPending,
    hostsError:fleet.error, go, choose, connect, openMany, edit:(node,rotate)=>setForm({node,rotate}), removeHost, refresh,
    pick:(choose,activeOnly)=>setPicker({choose,activeOnly}), logout:attemptLogout, signedOut, showRecovery,
  }}>
    <WriteApprovalProvider>
    <div className={cx('console',collapsed && 'compact',mobile && 'nav-open',full && isTerm && 'focus-terminal')}>
      {mobile && <button className="mobile-backdrop" onClick={()=>setMobile(false)} aria-label="关闭导航"/>}
      <aside className="sidebar">
        <div className="side-brand">
          <button type="button" className="home-btn" onClick={()=>go('overview')} aria-label="Portal 首页"><Brand/></button>
          <IconButton label="关闭导航" icon={X} className="mobile-only" onClick={()=>setMobile(false)}/>
        </div>
        <nav className="side-nav" aria-label="主导航">
          {navigation.map(([heading,pages])=>{
            const available = pages.filter(id=>visible(id,me))
            if (!available.length) return null
            return <div key={heading} className="side-section">
              <div className="side-title">{heading}</div>
              {available.map(id=>{
                const Icon = icons[id]
                const current = id===page || (id==='hosts' && page==='detail')
                const badge = id==='terminal' ? termCount : id==='hosts' ? hosts.length : id==='alerts'?pendingAlerts:id==='security'?highRiskHosts:0
                const item=<button type="button" key={id} className={cx('nav-item',current && 'nav-current',(id==='alerts'||id==='security')&&badge>0&&'alerts-pending')} onClick={()=>go(id)}
                  title={id==='security'&&badge>0?badge+' 个节点有高风险线索':undefined}
                  aria-current={current?'page':undefined} aria-label={pageNames[id]}>
                  <Icon/><span>{pageNames[id]}</span>{badge>0 && <small>{badge}</small>}
                </button>
                return collapsed ? <Tip key={id} label={pageNames[id]}>{item}</Tip> : item
              })}
            </div>
          })}
        </nav>
        <Menu align="start" className="profile-menu" trigger={
          <button className="profile-trigger" aria-label="账号菜单">
            <span className="avatar">{me.user.slice(0,1).toUpperCase()}</span>
            <span className="profile-label"><strong className="truncate">{me.user}</strong><span>{roleNames[me.profile.role]}</span></span>
            <ChevronDown/>
          </button>
        }>
          <Item icon={Settings2} onClick={()=>go('settings')}>账号与安全</Item>
          <Item icon={light ? Moon : Sun} onClick={toggle}>{light?'深色模式':'浅色模式'}</Item>
          <MenuDivider/>
          <Item icon={LogOut} danger onClick={attemptLogout}>退出登录</Item>
        </Menu>
      </aside>

      <section className="shell">
        <div className="topbar">
          <div className="top-left">
            <IconButton label="打开导航" icon={MenuIcon} className="mobile-only" onClick={()=>setMobile(true)}/>
            <IconButton label={collapsed?'展开导航':'收起导航'} icon={collapsed ? PanelLeftOpen : PanelLeftClose} className="hide-mobile"
              onClick={()=>{remember('compact',collapsed?'0':'1');setCollapsed(!collapsed)}}/>
            <i className="top-divider hide-mobile"/>
            {isHostTool && selected ? <button className="switch-node" onClick={()=>setPicker({})}>
              <i className={cx('dot','status-'+selected.state.status)}/><b className="truncate">{selected.name}</b><ChevronDown/>
            </button> : <span className="breadcrumb-group">{page==='members'||page==='settings'||page==='audit'?'平台管理':'工作空间'}</span>}
            <ChevronRight className="crumb-arrow"/>
            <span className="current-crumb">{pageNames[page]}</span>
          </div>
          <div className="top-right">
            <button type="button" className="global-search" onClick={()=>setPicker({commands:true})} aria-label="搜索节点或操作">
              <Search/><span>搜索节点或操作</span><kbd>{isTerm&&platformKey==='Ctrl'?'Ctrl ⇧ K':platformKey+' K'}</kbd>
            </button>
            <i className="top-divider hide-mobile"/>
            {(pendingAlerts>0||alarms.data?.degraded)&&<IconButton icon={BellRing} label={pendingAlerts?pendingAlerts+' 条告警待处理':'告警记录写入异常'} className="pending-alerts-button" onClick={()=>go('alerts')}/>}
            <TransferButton/>
            <ThemeToggle light={light} toggle={toggle}/>
            <IconButton label="账号与安全" icon={ShieldCheck} onClick={()=>go('settings')} className={cx('security-shortcut',me.profile.mfa&&'verified')}/>
          </div>
        </div>
        <div ref={scroll} className="content-scroll" hidden={isTerm}>
          <div className="page">
            {!isTerm && <Suspense fallback={<Loading/>}><PageContent/></Suspense>}
          </div>
        </div>
        {termStarted && visible('terminal',me) && <div className="term-area" hidden={!isTerm}>
          <Suspense fallback={<Loading label="正在加载终端"/>}>
            <TerminalWorkspace request={termRequests[0]||null} active={isTerm} full={full} setFull={setFull} onCount={setTermCount} onRequestDone={()=>setTermRequests(q=>q.slice(1))}/>
          </Suspense>
        </div>}
      </section>
      {picker && <SwitcherDialog options={picker} onClose={()=>setPicker(null)}/>}
      <TransferHub/>
      {form && <HostForm node={form.node} rotate={form.rotate} onClose={()=>setForm(null)}/>}
    </div>
    </WriteApprovalProvider>
  </Workspace.Provider>
}

function PageContent() {
  const { location, selected, me, hostsError, loading, refresh, go }=useWorkspace()
  const page=location.page
  if (!visible(page,me)) return <Empty icon={ShieldCheck} title="没有此页面的访问权限"><Button onClick={()=>go('overview')}>返回概览</Button></Empty>
  if (page==='overview') return <Dashboard/>
  if (page==='hosts') return <NodeList/>
  if (page==='alerts')return <Alerts key={location.target||'all'}/>
  if (hostPages.includes(page)) {
    if (loading) return <Loading/>
    if (hostsError && !selected) return <ErrorState error={hostsError} retry={refresh}/>
    if (!selected) return <NoHost/>
    if (page==='detail') return <Dashboard detail={selected}/>
    if (!canManage(me.profile,selected.id)) return <Empty icon={ShieldCheck} title="没有此节点的运维权限"/>
    if (selected.disabled) return <Empty icon={Server} title="节点连接已暂停"><Button onClick={()=>go('detail',selected)}>查看节点</Button></Empty>
    return <Operations key={page+selected.id} node={selected}/>
  }
  return <Administration key={page}/>
}

export function NoHost() {
  const {me,hosts,edit,go,pick}=useWorkspace()
  if (hosts.length) return <Empty icon={Server} title="请选择目标节点"><Button icon={Server} onClick={()=>pick()}>选择节点</Button><Button variant="ghost" onClick={()=>go('hosts')}>节点管理</Button></Empty>
  return <Empty icon={Server} title="暂无可用节点" note={me.profile.role==='admin'?'添加一个远程 Linux 节点，即可在这里进行管理。':'请联系平台管理员分配节点。'}>
    {me.profile.role==='admin' && <Button icon={Plus} variant="primary" onClick={()=>edit()}>添加节点</Button>}
  </Empty>
}

function SwitcherDialog({options,onClose}:{options:Switcher;onClose:()=>void}) {
  const {hosts,choose,selected,go,me,edit,connect,location}=useWorkspace()
  function run(fn:()=>void) {onClose();fn()}
  function jump(node:Host) {
    if (options.choose) { options.choose(node); return }
    if (options.commands && location.page==='terminal' && !node.disabled && canManage(me.profile,node.id)) {connect(node);return}
    if (!options.commands && hostPages.includes(location.page)) choose(node)
    else go('detail',node)
  }
  const eligible = options.activeOnly ? hosts.filter(h=>!h.disabled&&canManage(me.profile,h.id)) : hosts
  return <Modal title={options.commands ? '快速访问' : '切换节点'} onClose={onClose} className="switcher">
    <Command loop label="搜索">
      <div className="command-input"><Search/><Command.Input autoFocus placeholder={options.commands?'搜索节点、页面或操作…':'搜索节点名称、分组或 IP…'}/><kbd>Esc</kbd></div>
      <Command.List>
        <Command.Empty>未找到匹配结果</Command.Empty>
        {!!eligible.length && <Command.Group heading={location.page==='terminal' && options.commands ? '打开新终端' : '节点'}>
          {eligible.map(node=><Command.Item key={node.id} value={'host '+node.id+' '+nodeSearch(node)} onSelect={()=>run(()=>jump(node))}>
            <Server/><strong className="truncate">{node.name}</strong><span className="mono truncate">{address(node)}</span>
            <div className="grow"/>{selected?.id===node.id&&<CircleCheck className="accent"/>}<Status status={node.state.status}/>
          </Command.Item>)}
        </Command.Group>}
        {me.profile.role==='admin' && <Command.Group heading="操作">
          <Command.Item value="添加节点 new host" onSelect={()=>run(()=>edit())}><Plus/>添加节点</Command.Item>
        </Command.Group>}
        {options.commands && <Command.Group heading="页面">
          {navigation.flatMap(([,items])=>items).filter(p=>visible(p,me)).map(p=>{
            const Icon = icons[p]
            return <Command.Item value={pageNames[p]+' '+p} key={p} onSelect={()=>run(()=>go(p))}><Icon/>{pageNames[p]}<div className="grow"/><ArrowRight/></Command.Item>
          })}
        </Command.Group>}
      </Command.List>
      <div className="command-foot"><CommandIcon/><span>快速切换</span><div className="grow"/><kbd>↑</kbd><kbd>↓</kbd>选择<kbd>Enter</kbd>打开</div>
    </Command>
  </Modal>
}
