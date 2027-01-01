export type Reach='open'|'limited'|'blocked'|'local'|'unbound'|'unknown'
export type Owner={name:string;pid:number;version?:string}
export type Traffic={internal:number;external:number;local:number;received?:number;sent?:number;download?:number;upload?:number}
export type Endpoint={
  protocol:'tcp'|'udp';address:string;port:number;device?:string;namespace?:string;dual?:boolean
  listening:boolean;receiveQ:number;sendQ:number;noQueues?:boolean;owners:Owner[];traffic?:Traffic;forward?:string
  external:Reach;internal:Reach;sources?:string[];evidence?:string[]
}
export type Report={endpoints:Endpoint[];policies:string[];coverage:Record<string,string>}
export const reachLabels:Record<Reach,string>={
  open:'放行',limited:'部分放行',blocked:'阻断',local:'仅本机',unbound:'无直连绑定',unknown:'待确认',
}
export const allowed=(r:Reach)=>r==='open'||r==='limited'
export const uncertain=(e:Endpoint)=>e.external==='unknown'||e.internal==='unknown'
export const internalOnly=(e:Endpoint)=>allowed(e.internal)&&!allowed(e.external)&&!uncertain(e)
export const blocked=(e:Endpoint)=>!allowed(e.external)&&!allowed(e.internal)&&!uncertain(e)&&e.internal!=='local'
export const count=(e:Endpoint)=>e.traffic?e.traffic.internal+e.traffic.external+e.traffic.local:undefined
export const binding=(e:Endpoint)=>e.address+(e.device?'%'+e.device:'')
export const endpointKey=(e:Endpoint)=>[e.namespace,e.protocol,e.port,binding(e)].join('/')
export const portName=(e:Endpoint)=>e.port+'/'+e.protocol.toUpperCase()
export const ownerName=(e:Endpoint)=>e.owners[0]?.name||(!e.listening?'转发目标':'进程不可见')
export function exposure(e:Endpoint){
  if(e.internal==='local')return '仅本机'
  if(allowed(e.external))return allowed(e.internal)?'外网 + 内网':uncertain(e)?'外网 · 内网待确认':'仅外网'
  if(internalOnly(e))return '仅内网'
  if(allowed(e.internal))return '内网 · 外网待确认'
  return uncertain(e)?'待确认':e.internal==='unbound'&&e.external==='unbound'?'无绑定':'已阻断'
}
export function rank(e:Endpoint){
  if(allowed(e.external))return allowed(e.internal)?1:0
  if(allowed(e.internal))return 2
  if(uncertain(e))return 3
  return e.internal==='local'?5:4
}
