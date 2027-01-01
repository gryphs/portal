import { useState } from 'react'
import { Activity, ArrowDown, ArrowUp, ChevronDown, Globe2, Network } from 'lucide-react'
import { bytes, cx } from '../../format'
import { Modal, Notice } from '../../ui'
import { ProcessInspection } from '../ProcessDetail'
import type { Target } from '../shared'
import { allowed, binding, count, exposure, portName, reachLabels, type Endpoint } from './model'

export default function PortDetail({node,endpoint:e,close}:Target&{endpoint:Endpoint;close:()=>void}){
  const [selected,setSelected]=useState(Math.max(0,e.owners.findIndex(o=>o.version)))
  const owner=e.owners[selected]
  const t=e.traffic
  return <Modal title={portName(e)+' · '+exposure(e)} description={node.name+' · '+node.address} onClose={close} className="inspect-modal port-detail" wide>
    <div className="net-binding">
      <b className="mono">{binding(e)}</b>
      <span>{e.dual?'双栈':e.address.includes(':')?'IPv6':'IPv4'} · {e.namespace?'网络命名空间 '+e.namespace:'宿主机'}</span>
      {e.forward&&<span className="mono">DNAT → {e.forward==='multiple'?'多个目标':e.forward}</span>}
    </div>
    <div className="net-access">
      {(['external','internal'] as const).map(key=>{
        const Icon=key==='external'?Globe2:Network
        return <span key={key} className={cx(allowed(e[key])?'net-'+key:e[key]==='unknown'?'net-unknown':'net-blocked')}>
          <Icon/>{key==='external'?'外网':'内网'}<b>{reachLabels[e[key]]}</b>
        </span>
      })}
    </div>
    {!!e.sources?.length&&<div className="net-prefixes"><span>命中放行规则的来源</span>{e.sources.map(ip=><code key={ip}>{ip}</code>)}</div>}
    <div className="net-traffic">
      <span><Activity/>{e.protocol==='tcp'?'已建立连接':'UDP 跟踪流'} <b>{count(e)??'—'}</b></span>
      <span><ArrowDown/>接收 <b>{bytes(t?.received)}</b></span><span><ArrowUp/>发送 <b>{bytes(t?.sent)}</b></span>
    </div>
    {(t?.download!=null||t?.upload!=null)&&<div className="net-traffic">
      <span>短时采样速率</span>
      <span><ArrowDown/>接收 <b>{t.download==null?'—':bytes(t.download)+'/s'}</b></span>
      <span><ArrowUp/>发送 <b>{t.upload==null?'—':bytes(t.upload)+'/s'}</b></span>
    </div>}
    <details className="net-proof">
      <summary><ChevronDown/>判定依据与流量明细</summary>
      {e.evidence?.map(item=><div key={item}>{item}</div>)}
      {t&&<div>活跃来源 · 外网 {t.external}、内网 {t.internal}、本机 {t.local}</div>}
      {e.listening&&!e.noQueues&&<div>{e.protocol==='tcp'?'等待接收的连接 / 队列上限':'接收 / 发送队列（字节）'} · {e.receiveQ} / {e.sendQ}</div>}
      <p>按主机侧地址、路由和入站规则推断新连接。字节数来自当前活跃流的可见累计计数，缺失项显示为 —。访问路径还可能受上游网络、容器和应用策略影响。</p>
    </details>
    <h3>{e.listening?'监听进程':'后端进程'}{e.owners.length>1?' · '+e.owners.length:''}</h3>
    {e.owners.length>1&&<div className="net-owners" role="group" aria-label="切换监听进程">
      {e.owners.map((o,i)=><button type="button" className="mono" aria-pressed={i===selected} key={o.pid} onClick={()=>setSelected(i)}>{o.name} · {o.pid}</button>)}
    </div>}
    {owner?.version?<ProcessInspection key={owner.pid} node={node} pid={owner.pid} version={owner.version} close={close}/>:
      <Notice tone="warning">{owner?'PID '+owner.pid+' 的启动标识不可读，无法核对进程身份。':e.listening?'未读取到所属进程。请检查 SSH 账号的进程查看权限，或刷新拓扑。':'未能将转发目标关联到可见的监听进程。'}</Notice>}
  </Modal>
}
