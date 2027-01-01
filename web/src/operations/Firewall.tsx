import { useWorkspace } from '../workspace'
import { useWrite } from './WriteApproval'
import { useState } from 'react'
import { BrickWall, ChevronDown, LockKeyhole, Network, Plus, Shield, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { message, needsRefresh } from '../api'
import { Actions, Button, CardHeading, CopyButton, Empty, Field, Modal, Notice, SearchBox, Segments, Select, TextInput, Tip } from '../ui'
import { Flag, Result, ToolHeader, usePages, useRemote, type Target } from './shared'
import './security.css'

type Family='ipv4'|'ipv6'|'dual'
type PortRange={first:number;last:number;protocol:string}
type Rule={port:number;protocol:string;policy:string;source:string;runtime:boolean;permanent:boolean;family?:Family;changeFamily?:Family}
type Data={backend:string;active:boolean;zone:string;sshPort:number;ufwFamily?:Family;rules:Rule[];raw:string;version:string
  portRanges?:PortRange[];unknownPorts?:boolean;permanentPorts?:string}
const inRange=(state:Data,port:number,protocol:string)=>state.portRanges?.some(r=>r.protocol===protocol&&r.first<=port&&port<=r.last)
const familyNames={ipv4:'IPv4',ipv6:'IPv6',dual:'IPv4 和 IPv6'}
const names:Record<string,string>={ufw:'UFW',firewalld:'firewalld',nftables:'nftables',iptables:'iptables',none:'未检测到防火墙'}
type FormProps=Target&{state:Data;close:()=>void;onSaved:()=>void;protectedPorts:number[]}

function RuleEditor({node,state,close,onSaved,protectedPorts}:FormProps){
  const ufw=state.backend==='ufw'
  const [protocol,setProtocol]=useState<'tcp'|'udp'>('tcp')
  const [policy,setPolicy]=useState<'allow'|'deny'>('allow')
  const [port,setPort]=useState('')
  const [limit,setLimit]=useState(ufw?'network':'any')
  const [source,setSource]=useState('')
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const write=useWrite()
  const from=limit==='network'?source.trim():'any'
  const family=ufw?(limit==='any'?state.ufwFamily:from.includes(':')?'ipv6':'ipv4'):undefined
  const unknown=ufw&&(!family||family==='ipv6'&&state.ufwFamily!=='dual')
  const blocked=protocol==='tcp'&&protectedPorts.includes(Number(port))
  const overlap=inRange(state,Number(port),protocol)
  const invalid=!from||blocked||unknown||overlap||Number(port)<1||Number(port)>65535||!Number.isInteger(Number(port))||limit==='network'&&['any','Anywhere'].includes(from)
  async function submit(){
    if(busy||invalid)return
    setBusy(true);setError('')
    try{
      if(!await write(node,'firewall',{backend:state.backend,version:state.version,action:'add',port:Number(port),protocol,policy,source:from,family}))return
      toast.success('已添加规则');onSaved()
    }catch(err){
      if(needsRefresh(err)){
        toast.error(message(err),{duration:10_000})
        onSaved()
      }else setError(message(err))
    }finally{setBusy(false)}
  }
  return <Modal title="添加入站规则" description={node.name+' · '+names[state.backend]+(state.zone?' · '+state.zone:'')} onClose={close} locked={busy}>
    <form onSubmit={e=>{e.preventDefault();void submit()}}>
      <div className="form-stack">
          {ufw&&<Segments label="策略" value={policy} options={[['allow','放行'],['deny','拒绝']]} onChange={setPolicy}/>}
          <div className="form-columns">
            <Field label="目标端口"><TextInput type="number" autoFocus min={1} max={65535} value={port} onChange={e=>setPort(e.target.value)} required placeholder="1–65535"/></Field>
            <Field label="协议"><Select label="协议" value={protocol} choices={[['tcp','TCP'],['udp','UDP']]} onChange={v=>setProtocol(v==='udp'?'udp':'tcp')}/></Field>
          </div>
          <Field label="来源" hint={ufw?'网络地址须使用规范的 CIDR 表示法。':'在 firewalld 默认区域同时放行运行时和永久端口。'}>
            <Select value={limit} label="来源范围" choices={[['network','指定 IP 或网段'],['any','所有地址'+(state.ufwFamily?' · '+familyNames[state.ufwFamily]:'')]]} onChange={setLimit} disabled={!ufw}/>
            {limit==='network'&&<TextInput value={source} onChange={e=>setSource(e.target.value)} placeholder="192.0.2.0/24" required/>}
          </Field>
          {blocked&&<Notice tone="error">此 TCP 端口受保护，请选择其他端口。</Notice>}
          {overlap&&<Notice tone="warning">{ufw?'现有 UFW 规则覆盖此端口，无法单独变更。请核对原始输出。':'运行时或永久配置中已存在覆盖此端口的端口段，不能单独变更。'}</Notice>}
          {unknown&&<Notice tone="warning">无法确认此地址族的生效范围。请核对 UFW 的 IPv6 设置或指定单个 IPv4 来源。</Notice>}
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions>
        <Button onClick={close} disabled={busy}>取消</Button>
        <Button variant="primary" icon={Shield} type="submit" disabled={invalid} busy={busy}>检查规则</Button>
      </Actions>
    </form>
  </Modal>
}

function Rules({state,node,refresh}:Target&{state:Data;refresh:()=>void}){
  const [q,setQ]=useState('')
  const [adding,setAdding]=useState(false)
  const [busy,setBusy]=useState(false)
  const write=useWrite()
  const supported=['ufw','firewalld'].includes(state.backend)
  const knownPort=Number.isInteger(state.sshPort)&&state.sshPort>0&&state.sshPort<=65535
  const editable=state.active&&supported&&knownPort&&!state.unknownPorts
  const ports=[...new Set([22,node.port,state.sshPort,11888].filter(Boolean))]
  const {items,pagination,reset}=usePages(state.rules.filter(r=>(r.port+'/'+r.protocol+' '+r.source+' '+r.policy+' '+(r.family||'')).includes(q.trim().toLowerCase())))
  async function erase(r:Rule) {
    if(busy)return
    setBusy(true)
    try{
      if(!await write(node,'firewall',{action:'remove',backend:state.backend,version:state.version,port:r.port,protocol:r.protocol,policy:r.policy,source:r.source,family:r.changeFamily}))return
      toast.success('已移除规则')
    }catch(err){toast.error(message(err),{duration:10_000})}finally{setBusy(false)}
    refresh()
  }
  return <div className="stack">
    <section className="card firewall-overview">
      <span className="wall-icon"><BrickWall/></span>
      <div className="grow">
        <h2 className="inline">{names[state.backend]}{supported&&<Flag dot tone={state.active?'success':'warning'}>{state.active?'已启用':'未启用'}</Flag>}</h2>
        <p>{state.zone?'默认区域 '+state.zone+' · ':''}{editable?'仅管理可精确识别的单端口入站规则，请结合下方原始输出核对。':state.unknownPorts?'无法完整识别端口列表，防火墙仅可查看。':supported&&state.active?'无法确认实际 SSH 管理端口，防火墙仅可查看。':supported?'防火墙已停用。请从可信控制台检查配置后启用。':state.backend==='none'?'无法管理该节点的防火墙。':'当前后端提供只读原始输出。'}</p>
      </div>
      {editable&&<Button variant="primary" disabled={busy} icon={Plus} onClick={()=>setAdding(true)}>添加规则</Button>}
    </section>
    {editable&&<>
      <section className="card">
        <CardHeading title={<>入站规则 <span className="count">{state.rules.length}</span></>}>
          <SearchBox value={q} onChange={v=>{setQ(v);reset()}} placeholder="端口、协议或来源"/>
        </CardHeading>
        {!items.length?<Empty icon={BrickWall} title={q?'未找到匹配规则':'没有可管理的单端口规则'}/>:<>
          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>端口 / 协议</th><th>来源</th><th>策略</th><th>生效范围</th><th className="align-right">操作</th></tr></thead>
              <tbody>{items.map((r,i)=>{
                const locked=r.protocol==='tcp'&&ports.includes(r.port)
                return <tr key={i}>
                  <td className="mono">{r.port}/{r.protocol.toUpperCase()}</td>
                  <td>{r.source==='any'?'所有地址':r.source} {r.family&&<Flag>{familyNames[r.family]}</Flag>}</td>
                  <td><Flag tone={r.policy==='allow'?'success':'error'}>{r.policy==='allow'?'允许':'拒绝'}</Flag></td>
                  <td>{r.permanent&&r.runtime?'运行时与永久':r.runtime?'仅运行时':'仅永久'}</td>
                  <td className="align-right">{locked?<Tip label="关键端口受保护"><span className="inline small muted" tabIndex={0}><LockKeyhole/>受保护</span></Tip>:
                    inRange(state,r.port,r.protocol)?<Tip label="此端口与其他规则或端口段重叠"><span className="inline small muted" tabIndex={0}><LockKeyhole/>{state.backend==='ufw'?'规则重叠':'端口段内'}</span></Tip>:
                    state.backend==='ufw'&&!r.changeFamily?<Tip label="地址族、注释或重复规则使变更范围不明确"><span className="inline small muted" tabIndex={0}><LockKeyhole/>仅查看</span></Tip>:
                    <Button disabled={busy} icon={Trash2} size="sm" variant="ghost" onClick={()=>erase(r)}>{r.changeFamily==='dual'?'移除双栈':'移除'}</Button>}</td>
                </tr>
              })}</tbody>
            </table>
          </div>
          {pagination}
        </>}
      </section>
      <Notice>受保护的 TCP 端口包括 {ports.join('、')}。提交前会重新读取防火墙状态，规则发生变化时将拒绝本次修改。</Notice>
    </>}
    {(state.raw||state.permanentPorts)&&<details className="card firewall-raw" open={!editable}>
      <summary><ChevronDown/>原始输出 <span className="muted small">{names[state.backend]}</span></summary>
      <div className="row"><span className="small muted">节点返回的只读配置</span><CopyButton text={state.raw}/></div>
      <pre className="raw-block">{state.raw}</pre>
      {state.backend==='firewalld'&&<>
        <div className="row"><span className="small muted">永久配置 · 默认区域端口</span>{state.permanentPorts&&<CopyButton text={state.permanentPorts}/>}</div>
        <pre className="raw-block">{state.permanentPorts||'未列出端口'}</pre>
      </>}
    </details>}
    {editable&&adding&&<RuleEditor node={node} state={state} protectedPorts={ports} close={()=>setAdding(false)} onSaved={()=>{setAdding(false);refresh()}}/>}
  </div>
}
export default function Firewall({node}:Target){
  const {go}=useWorkspace()
  const query=useRemote<Data>(node,'firewall')
  return <>
    <ToolHeader node={node} query={query}><Button icon={Network} onClick={()=>go('network',node)}>网络拓扑</Button></ToolHeader>
    <Result query={query}>{state=><Rules node={node} state={state} refresh={query.refetch}/>}</Result>
  </>
}

