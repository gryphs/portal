import { APIError, api, isCurrentSession, nodePath, nodePost, serverNow } from '../api'
import type { NodeInfo } from '../model'

export type Scan={kind:'usage'|'large';path:string;minMiB:number}
export type DiskItem={path:string;bytes:number}
export type Completed=Scan&{
  items:DiskItem[];count:number;total:number;direct:number;other:number;partial:boolean
  checked:string;expires:string
}
export const matches=(a:Scan,b:Scan)=>a.path===b.path&&a.kind===b.kind&&a.minMiB===b.minMiB

type Snapshot={
  results?:Completed[]
  pending?:Scan
  error?:unknown
  retryAt?:number
  expired?:boolean
}

// The workspace owns requests. Unmounting the scanner only detaches its view.
export class DiskSession {
  readonly node:NodeInfo
  private state:Snapshot={}
  private listeners=new Set<()=>void>()
  private controller?:AbortController
  private reload=false
  private expiry?:number
  private retry?:number
  private changed:()=>void
  last=''
  constructor(node:NodeInfo,changed:()=>void){
    this.node=node
    this.changed=changed
  }
  get=()=>this.state
  subscribe=(notify:()=>void)=>{
    this.listeners.add(notify)
    return ()=>{this.listeners.delete(notify)}
  }
  private set(patch:Snapshot){
    this.state={...this.state,...patch}
    this.listeners.forEach(fn=>fn())
  }
  private publish(results:Completed[]){
    clearTimeout(this.expiry)
    const remaining=results.length?Date.parse(results[0].expires)-serverNow():0
    if(remaining>0)this.expiry=window.setTimeout(this.expire,remaining)
    this.set({results:remaining>0?results:[],expired:results.length>0&&remaining<=0})
  }
  expire=()=>{
    if(this.state.results?.length)this.publish(this.state.results)
  }
  private failure(error:unknown){
    if(error instanceof APIError&&['denied','disabled','not_found','conflict','expired','csrf'].includes(error.code)){
      clearTimeout(this.expiry)
      this.set({error,results:undefined})
    }else this.set({error})
  }
  load=async()=>{
    // A cross-tab update can arrive during an earlier restore or scan.
    // Never let an old snapshot overwrite a more recent report.
    if(this.state.pending){this.reload=true;return}
    this.controller?.abort()
    const c=this.controller=new AbortController()
    this.set({error:undefined})
    try{
      const data=await api<Completed[]>(nodePath(this.node,'disk/session'),{revision:this.node.revision,signal:c.signal})
      if(!c.signal.aborted)this.publish(data)
    }catch(error){
      if(!c.signal.aborted)this.failure(error)
    }finally{
      if(this.controller===c)this.controller=undefined
    }
  }
  async scan(scan:Scan,refresh=false){
    if(this.state.pending||this.state.retryAt)return
    if(this.controller){this.controller.abort();this.reload=true}
    const c=this.controller=new AbortController()
    this.set({pending:scan,error:undefined})
    try{
      const result=await nodePost<Completed>(this.node,'disk',{...scan,session:refresh?'refresh':'reuse'},c.signal)
      if(c.signal.aborted)return
      const previous=this.state.results?.filter(r=>r.expires===result.expires&&!matches(r,result))??[]
      this.last=result.checked
      this.publish([...previous,result])
      this.changed()
    }catch(error){
      if(c.signal.aborted)return
      if(error instanceof APIError&&error.retryAfter){
        const delay=error.retryAfter*1000
        this.set({retryAt:Date.now()+delay})
        this.retry=window.setTimeout(()=>this.set({retryAt:undefined}),delay)
      }else this.failure(error)
    }finally{
      if(this.controller===c){
        this.controller=undefined
        this.set({pending:undefined})
        if(this.reload){this.reload=false;void this.load()}
      }
    }
  }
  cancel=()=>this.controller?.abort()
  clearError=()=>{if(this.state.error)this.set({error:undefined})}
  dispose(){
    this.cancel()
    this.controller=undefined
    clearTimeout(this.expiry)
    clearTimeout(this.retry)
  }
}

export class DiskSessions {
  private sessions=new Map<string,DiskSession>()
  private channel?:BroadcastChannel
  private login:string
  constructor(login:string){this.login=login}
  connect=()=>{
    if('BroadcastChannel' in window){
      this.channel=new BroadcastChannel('portal-disk-v1')
      this.channel.onmessage=({data})=>{
        if(data?.login===this.login&&isCurrentSession(this.login))void this.sessions.get(data.host)?.load()
      }
    }
    return ()=>{
      this.channel?.close()
      for(const s of this.sessions.values())s.dispose()
      this.sessions.clear()
    }
  }
  forNode(node:NodeInfo){
    let session=this.sessions.get(node.id)
    if(!session||session.node.revision!==node.revision){
      session?.dispose()
      session=new DiskSession(node,()=>this.channel?.postMessage({login:this.login,host:node.id}))
      this.sessions.set(node.id,session)
    }
    return session
  }
  reconcile(hosts:NodeInfo[]){
    for(const [id,s] of this.sessions){
      if(!hosts.some(h=>h.id===id&&h.revision===s.node.revision&&!h.disabled)){
        s.dispose()
        this.sessions.delete(id)
      }
    }
  }
}
