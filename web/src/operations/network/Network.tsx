import { useMemo, useState } from 'react'
import {
  Activity, BrickWall, ChevronDown, CircleHelp, Globe2, List, Network as NetworkIcon,
  Radio, ScanSearch, Waypoints,
} from 'lucide-react'
import { bytes } from '../../format'
import { Button, Empty, IconButton, Notice, SearchBox, Select } from '../../ui'
import { useWorkspace } from '../../workspace'
import { Result, ToolHeader, usePages, useRemote, type Target } from '../shared'
import { allowed, binding, blocked, count, endpointKey, exposure, internalOnly, portName, rank, reachLabels, uncertain, type Endpoint, type Report } from './model'
import PortDetail from './PortDetail'
import Topology from './Topology'
import './network.css'

const filters=[
  {id:'all',name:'全部端点',icon:Waypoints,test:()=>true},
  {id:'external',name:'外网放行',icon:Globe2,test:(e:Endpoint)=>allowed(e.external)},
  {id:'internal',name:'内网放行',icon:NetworkIcon,test:(e:Endpoint)=>allowed(e.internal)},
  {id:'unknown',name:'待确认',icon:CircleHelp,test:uncertain},
  {id:'active',name:'活跃流',icon:Activity,test:(e:Endpoint)=>!!count(e)},
]
const scopes:Record<string,(e:Endpoint)=>boolean>={
  lan:internalOnly,local:e=>e.internal==='local',blocked,ns:e=>!!e.namespace,dnat:e=>!!e.forward,listen:e=>e.listening,
}
const sourceNames:Record<string,string>={
  listeners:'监听套接字',boot:'进程启动标识',addresses:'接口地址',routes:'路由',namespaces:'网络命名空间',
  tcp:'TCP 连接',udp:'UDP 跟踪',nft:'nftables',ipv4:'iptables',ipv6:'ip6tables',ufw:'UFW',firewalld:'firewalld',ipset:'ipset 地址集',
}
const statusNames:Record<string,string>={complete:'已读取',partial:'部分可见',invalid:'读取失败',denied:'无法读取',missing:'工具缺失'}

function Coverage({data}: {data:Report}){
  const listening=data.endpoints.filter(e=>e.listening)
  const hidden=listening.filter(e=>!e.owners.length)
  return <details className="net-coverage">
    <summary><ChevronDown/>采集依据 <span className="truncate">{data.policies.join(' · ')||'防火墙不可见'}</span></summary>
    <div>
      <p>读取到 {listening.length} 个监听端点，{hidden.length} 个未显示所属进程。另有 {data.endpoints.length-listening.length} 个无主机监听的转发入口。外网与内网的放行计数可重叠。</p>
      <p>内网包括私有、共享、链路本地和直连网段，含 Docker 网桥。外网指其余来源经可见公网地址访问。按新连接匹配规则，优先使用内核规则。部分放行表示只确认了部分路径。</p>
      <p>宿主机 TCP 速率来自短间隔内可配对的同一套接字。无速率时显示当前流的累计字节，连接关闭后会减少。容器后端单独统计 TCP 流量，未知值显示为 —。</p>
      <div className="net-sources">{Object.entries(sourceNames).map(([id,label])=>
        <span key={id}>{label}<b className={data.coverage[id]==='complete'?'positive':'muted'}>{statusNames[data.coverage[id]]||'未知'}</b></span>)}</div>
    </div>
  </details>
}

function PortList({rows,open}:{rows:Endpoint[];open:(e:Endpoint)=>void}){
  const {items,pagination}=usePages(rows,40)
  return <>
    <div className="net-list">
      <div className="net-list-head"><span>端口 / 绑定</span><span>外网</span><span>内网</span><span>进程</span><span>活跃流 · 接收 / 发送</span></div>
      {items.map(e=><button type="button" className="net-list-row" key={endpointKey(e)} onClick={()=>open(e)}>
        <span><b className="mono">{portName(e)}</b><small className="mono wrap-text">{binding(e)} {e.namespace&&'NS '+e.namespace}</small>
          {e.forward&&<small>DNAT → {e.forward==='multiple'?'多个目标':e.forward}</small>}</span>
        {(['external','internal'] as const).map(key=><span key={key} className={allowed(e[key])?'net-'+key:e[key]==='unknown'?'net-unknown':'net-blocked'}>
          <span className="net-tag">{key==='external'?'外网':'内网'} </span>{reachLabels[e[key]]}</span>)}
        <span className="mono truncate">{e.owners[0]?.name||'—'}<small>{e.owners.length?'PID '+e.owners[0].pid+(e.owners.length>1?' +'+(e.owners.length-1):''):'进程不可见'}</small></span>
        <span>{count(e)??'—'}<small>{bytes(e.traffic?.received)} / {bytes(e.traffic?.sent)}</small></span>
      </button>)}
    </div>
    {pagination}
  </>
}

function Browser({data,open,refresh,interval}:{
  data:Report;open:(e:Endpoint)=>void;refresh:(s:string)=>void;interval:string
}){
  const [text,setText]=useState('')
  const [scope,setScope]=useState('')
  const [protocol,setProtocol]=useState('')
  const [filter,setFilter]=useState('all')
  const [graph,setGraph]=useState(true)
  const rows=useMemo(()=>{
    const word=text.toLowerCase().trim()
    const test=filters.find(f=>f.id===filter)!.test
    return data.endpoints.filter(e=>test(e)&&(!scope||scopes[scope](e))&&(!protocol||e.protocol===protocol)&&
      (!word||[portName(e),binding(e),e.namespace,e.forward,exposure(e),...e.sources||[],...e.owners.map(o=>o.name+' '+o.pid)].join(' ').toLowerCase().includes(word)))
      .sort((a,b)=>rank(a)-rank(b)||a.port-b.port)
  },[data,text,scope,filter,protocol])
  const active=data.endpoints.reduce((sum,e)=>sum+(count(e)||0),0)
  const partial=['listeners','addresses','routes','tcp','udp','namespaces','nft','ipv4','ipv6'].some(k=>data.coverage[k]==='partial')
  const key=[text,scope,filter,protocol].join('|')
  return <>
    <div className="net-summary card" role="group" aria-label="按访问范围筛选">
      {filters.map(({id,name,icon:Icon,test})=><button type="button" key={id} className={'net-'+id} aria-pressed={filter===id}
        onClick={()=>{setFilter(id===filter?'all':id);setScope('')}}>
        <span><Icon/>{name}</span>
        <strong>{id==='active'?(data.endpoints.some(e=>e.traffic)?active:'—'):data.endpoints.filter(test).length}</strong>
      </button>)}
    </div>
    {partial&&<Notice tone="warning">部分采集结果不完整，端点或流量计数可能偏低。请展开采集依据查看。</Notice>}
    {!data.policies.length&&<Notice tone="warning">当前 SSH 账号未读到可用的防火墙策略。能确认的监听和流量仍会显示。</Notice>}
    <section className="card net-panel">
      <div className="tools-row">
        <SearchBox value={text} onChange={setText} placeholder="搜索端口、进程、PID 或 IP"/>
        <Select value={protocol} label="传输协议" onChange={setProtocol} choices={[['','全部协议'],['tcp','TCP'],['udp','UDP']]}/>
        <Select value={scope} label="端点类型" onChange={setScope} choices={[['','全部类型'],['listen','全部监听'],['lan','仅内网'],['local','仅本机'],['blocked','已阻断'],['dnat','端口转发'],['ns','网络命名空间']]}/>
        <span className="grow"/>
        <Select label="拓扑刷新频率" value={interval} onChange={refresh} choices={[['','手动刷新'],['10000','每 10 秒'],['30000','每 30 秒'],['60000','每 60 秒']]}/>
        <div className="net-mode" role="group" aria-label="视图">
          <IconButton label="拓扑视图" icon={Waypoints} aria-pressed={graph} onClick={()=>setGraph(true)}/>
          <IconButton label="列表视图" icon={List} aria-pressed={!graph} onClick={()=>setGraph(false)}/>
        </div>
      </div>
      {!data.endpoints.length?<Empty icon={Radio} title={data.coverage.listeners==='complete'?'没有可见的监听端口':'未能完整读取监听端口'} note="请检查远端的 ss、netstat 和 SSH 账号权限。"/>:
        !rows.length?<Empty icon={ScanSearch} title="没有匹配的端点">
          <Button size="sm" onClick={()=>{setText('');setProtocol('');setScope('');setFilter('all')}}>清除筛选</Button>
        </Empty>:
          graph?<Topology key={key} rows={rows} open={open}/>:<PortList key={key} rows={rows} open={open}/>}
    </section>
    <div className="net-footer">
      <p>按主机侧规则推断。上游 NAT、云安全组和应用鉴权可能影响实际可达性。</p>
      <Coverage data={data}/>
    </div>
  </>
}

export default function Network({node}:Target){
  const {go}=useWorkspace()
  const [interval,setIntervalValue]=useState('')
  const [detail,setDetail]=useState<Endpoint>()
  const query=useRemote<Report>(node,'network',detail?0:Number(interval))
  return <>
    <ToolHeader node={node} query={query}>
      <Button icon={BrickWall} onClick={()=>go('firewall',node)}>防火墙</Button>
    </ToolHeader>
    <div className="net-workspace">
      <Result query={query}>{data=><Browser data={data} open={setDetail} interval={interval} refresh={setIntervalValue}/>}</Result>
    </div>
    {detail&&<PortDetail endpoint={detail} node={node} close={()=>setDetail(undefined)}/>}
  </>
}
