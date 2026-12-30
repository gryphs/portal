import { toast } from 'sonner'
import { APIError, downloadFile, isCurrentSession, message, queries, relayFile, upload } from '../../api'
import { download, join } from '../../format'
import type { NodeInfo } from '../../model'
import { checksum, localChecksum, type LocalChecksum } from './checksum'
import { maxTransfer, validName, type Entry } from './model'

// A task is bound to the exact endpoint revisions confirmed in the dialog.
// Navigation and live inventory updates never substitute a different target.
type Plan = {node:NodeInfo;path:string} & (
  | {kind:'upload'}
  | {kind:'download';entry:Entry;verify:boolean}
  | {kind:'relay';entry:Entry;target:NodeInfo;destination:string}
)
export type Part = {
  status?:string;proof?:LocalChecksum | {digest:string;using:'SFTP'};local?:File;name:string
  size:number;fraction:number;done:boolean;error?:string;speed?:number;uncertain?:boolean
}
export type Job = Plan & {
  id:string;items:Part[];state:'queued'|'running'|'finished';created:string;index:number;reason?:string
}
export const jobTitles = {upload:'上传文件',download:'下载文件',relay:'复制到其他节点'}
export const inFlight = (job:Job) => job.state!=='finished'
export const receivers = (job:Job) => job.kind==='relay'?[job.node,job.target]:[job.node]
export const targetOf = (job:Job) => job.kind==='relay'?job.target:job.node
export function pending(file:File|Entry,local?:File):Part {
  return {local,name:file.name,size:file.size,fraction:0,done:false,
    error:file.size>maxTransfer?'超过 512 MiB':!validName(file.name)?'名称无效':undefined}
}

type Snapshot={jobs:Job[];view:string}
type Permit={approval:string;checksum?:LocalChecksum}
export class Transfers {
  private snapshot:Snapshot={jobs:[],view:''}
  // Keep one-use approvals out of the observable job list and receipts.
  private permits=new Map<string,Permit[]>()
  private current?:{id:string;abort:AbortController}
  private listeners=new Set<()=>void>()
  private readonly session:string
  constructor(session:string){this.session=session}
  get=()=>this.snapshot
  subscribe=(notify:()=>void)=>{
    this.listeners.add(notify)
    return ()=>{this.listeners.delete(notify)}
  }
  private set(jobs:Job[],view=this.snapshot.view){
    this.snapshot={jobs,view:jobs.length?view:''}
    this.listeners.forEach(fn=>fn())
  }
  show=(id='list')=>this.set(this.snapshot.jobs,id)
  hide=()=>this.show('')
  clear=()=>this.set(this.snapshot.jobs.filter(inFlight),'list')
  count=()=>this.snapshot.jobs.filter(inFlight).length
  private patch(id:string,patch:Partial<Pick<Job,'state'|'items'|'index'|'reason'>>){
    this.set(this.snapshot.jobs.map(j=>j.id===id?{...j,...patch}:j))
  }
  private update(id:string,index:number,patch:Partial<Part>){
    const job=this.snapshot.jobs.find(j=>j.id===id)
    if(job?.state!=='running')return
    this.patch(id,{index,items:job.items.map((item,k)=>k===index?{...item,...patch}:item)})
  }
  enqueue(plan:Plan,items:Part[],permits:Permit[]=[]) {
    if(!isCurrentSession(this.session))return '会话已切换，请重新登录'
    if(!items.length||items.length>25||!items.some(item=>!item.error))return '请检查文件列表'
    if(plan.kind!=='download'&&(permits.length!==items.filter(item=>!item.error).length||
      permits.some(p=>!p.approval||plan.kind==='upload'&&!p.checksum)))return '已确认的写入与传输列表不匹配，请重新核对'
    if(this.count()>=8)return '最多同时安排 8 个任务，请等待已有任务完成'
    const id=crypto.randomUUID()
    const job:Job={...plan,id,items,index:-1,state:'queued',created:new Date().toISOString()}
    if(plan.kind!=='download')this.permits.set(id,permits)
    const pending=this.snapshot.jobs.filter(inFlight)
    const history=this.snapshot.jobs.filter(j=>!inFlight(j)).slice(-19)
    this.set([...history,...pending,job],id)
    this.schedule()
    return ''
  }
  private finish(id:string,reason?:string){
    this.permits.delete(id)
    const job=this.snapshot.jobs.find(j=>j.id===id)
    if(!job||!inFlight(job))return
    // Release every File handle, including skipped and cancelled entries.
    const items=job.items.map((item,i)=>{
      // Stopping a request does not revoke a publication on the node.
      // Only the active write may have run. Queued entries never started.
      const interrupted=job.kind!=='download'&&job.index===i&&!item.error&&!item.done
      const error=interrupted?'传输已中止，写入结果待核实':item.error||(!item.done?reason:undefined)
      return {...item,local:undefined,error,uncertain:item.uncertain||interrupted}
    })
    this.patch(id,{state:'finished',items,index:-1,reason})
    if(!isCurrentSession(this.session))return
    if(job.kind!=='download'&&job.state==='running'){
      const dest=targetOf(job)
      void queries.invalidateQueries({queryKey:['remote',dest.id,dest.revision,'files?path='+encodeURIComponent(job.path)]})
    }
    if(this.snapshot.view===id||this.snapshot.view==='list'||reason==='已取消')return
    if(items.every(item=>item.done))toast.success(jobTitles[job.kind]+'已完成，可在传输中心查看回执')
    else toast.warning('部分文件未完成，请在传输中心核对结果')
  }
  cancel=(id:string,reason='已取消')=>{
    if(this.current?.id===id)this.current.abort.abort(reason)
    this.finish(id,reason)
  }
  reconcile=(hosts:NodeInfo[])=>{
    for(const job of this.snapshot.jobs){
      if(inFlight(job)&&receivers(job).some(ref=>!hosts.some(h=>h.id===ref.id&&h.revision===ref.revision&&!h.disabled))){
        this.cancel(job.id,'节点配置或访问权限已变更')
      }
    }
    // Forget receipts as soon as the account loses access to either end.
    const jobs=this.snapshot.jobs.filter(job=>receivers(job).every(ref=>hosts.some(h=>h.id===ref.id)))
    if(jobs.length<this.snapshot.jobs.length){
      const view=this.snapshot.view
      this.set(jobs,!view||jobs.some(job=>job.id===view)?view:'list')
    }
  }
  reset=()=>{
    this.current?.abort.abort()
    this.permits.clear()
    this.set([],'')
  }
  private schedule(){
    // Serial dispatch limits the browser to one complete download Blob at a time.
    if(this.current||!isCurrentSession(this.session))return
    const job=this.snapshot.jobs.find(j=>j.state==='queued')
    if(!job)return
    const abort=new AbortController()
    this.current={id:job.id,abort}
    this.patch(job.id,{state:'running'})
    void this.execute(job,abort.signal).finally(()=>{
      this.current=undefined
      this.schedule()
    })
  }
  private async execute(job:Job,signal:AbortSignal){
    const {id,node,path}=job
    for(const [index,item] of job.items.entries()){
      if(item.error)continue
      if(signal.aborted||!isCurrentSession(this.session))return
      let start=0,previous=0
      let stage=''
      const update=(patch:Partial<Part>)=>this.update(id,index,patch)
      const phase=(status:string)=>{
        if(stage===status)return
        stage=status
        start=performance.now()
        previous=0
        update({status,fraction:0,speed:undefined})
      }
      const progress=(fraction:number)=>{
        const now=performance.now()
        if(fraction<1&&now-previous<100)return
        previous=now
        const elapsed=now-start
        update({fraction,speed:elapsed>=400?1000*item.size*fraction/elapsed:undefined})
      }
      try {
        let proof:Part['proof']
        switch(job.kind){
          case 'download': {
            const {entry,verify}=job
            phase('正在读取节点摘要')
            const source=verify?await checksum(node,entry,signal):null
            if(signal.aborted||!isCurrentSession(this.session))return
            phase('正在下载')
            const blob=await downloadFile(node,entry.path,entry.version,signal,progress)
            if(blob.size!==entry.size)throw new Error('大小不一致，已阻止保存')
            if(source){
              phase('浏览器校验')
              proof=await localChecksum(blob,signal,progress)
              if(proof.digest!==source.digest)throw new Error('摘要不一致，已阻止保存')
            }
            if(signal.aborted||!isCurrentSession(this.session))return
            download(blob,entry.name)
            break
          }
          case 'upload': {
            if(!item.local)throw new Error('本地文件不可用，请重新选择')
            const permit=this.permits.get(id)?.shift()
            if(!permit?.checksum)throw new APIError('approval','请重新确认本文件的写入操作')
            proof=permit.checksum
            phase('正在上传')
            if(signal.aborted||!isCurrentSession(this.session))return
            await upload(node,join(path,item.name),item.local,proof.digest,permit.approval,progress,signal)
            break
          }
          case 'relay': {
            const permit=this.permits.get(id)?.shift()
            if(!permit)throw new APIError('approval','请重新确认跨节点复制')
            phase('验证两端连接')
            const digest=await relayFile(node,job.target,job.entry.path,job.destination,job.entry.version,permit.approval,signal,step=>{
              phase(step.phase==='verify'?'正在回读核验':'正在复制')
              if(step.total>0)progress(step.completed/step.total)
            })
            proof={digest,using:'SFTP'}
            break
          }
        }
        update({done:true,fraction:1,proof,local:undefined})
      }catch(err){
        if(signal.aborted)return
        update({error:message(err),local:undefined,uncertain:err instanceof APIError&&err.code==='uncertain'})
        if(err instanceof APIError&&['approval','uncertain','denied','verify','expired','csrf','forbidden','network'].includes(err.code)){
          this.finish(id,'本批次已停止，请核对节点状态和访问权限')
          return
        }
      }
    }
    this.finish(id)
  }
}
