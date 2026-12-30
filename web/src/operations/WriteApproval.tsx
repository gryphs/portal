import { createContext, useCallback, useContext, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { ChevronDown, ShieldCheck } from 'lucide-react'
import { isCurrentSession, message, nodePath, post, serverNow } from '../api'
import type { NodeInfo } from '../model'
import { Actions, Button, LiteralPath, Loading, Modal, Notice } from '../ui'
import { useWorkspace } from '../workspace'
import './write-approval.css'

type Action = 'services'|'firewall'|'security/jail'|'files'
type Feature = Action|'files/upload'|'files/relay'
type Step = {access:'read'|'write';script:string;input?:string}
type Review = {
  access:'write';protocol:'SSH'|'SFTP';title:string;node:string;impact:string
  fields:{label:string;value:string;path?:boolean}[]
  commands:string[];steps?:Step[];confirmLabel?:string
  confirmations:string[];expires:string
}
type Request = {
  node:NodeInfo;target?:NodeInfo;feature:Feature;body:unknown;signal:AbortSignal
  resolve:(grants:string[]|null)=>void
}

const Approval = createContext<(request:Request)=>void>(request=>request.resolve(null))

// Do not enable confirmation on an incomplete or incompatible server reply.
function completeReview(r:Review,feature:Feature,body:unknown) {
  const text=(value:unknown)=>typeof value==='string'&&value.trim().length>0
  if(r?.access!=='write'||!text(r.title)||!text(r.node)||!text(r.impact)||
    r.confirmLabel!==undefined&&!text(r.confirmLabel)||!text(r.expires)||!Number.isFinite(Date.parse(r.expires))||
    !Array.isArray(r.fields)||!r.fields.length||!r.fields.every(f=>text(f?.label)&&text(f?.value))||
    !Array.isArray(r.commands)||!r.commands.length||!r.commands.every(text)||
    !Array.isArray(r.confirmations)||!r.confirmations.length||!r.confirmations.every(text)||
    new Set(r.confirmations).size!==r.confirmations.length)return false
  if(feature==='files/upload'){
    const items=(body as {items?:{path:string}[]})?.items
    if(!Array.isArray(items)||items.length!==r.confirmations.length||items.length!==r.fields.length||
      !items.every((item,i)=>r.fields[i].path&&r.fields[i].value===item.path))return false
  }else if(r.confirmations.length!==1)return false
  if(feature.startsWith('files'))return r.protocol==='SFTP'&&r.steps===undefined
  const order=feature==='firewall'?['read','write','read']:['read','write']
  return r.protocol==='SSH'&&Array.isArray(r.steps)&&r.steps.length===order.length&&
    r.steps.every((s,i)=>s?.access===order[i]&&text(s.script)&&(s.access==='read'&&s.input===undefined||text(s.input)))
}

// The initiating page owns the interaction. Navigating away, switching
// sessions or closing the dialog cannot resume a pending write elsewhere.
export function useWriteApproval() {
  const request = useContext(Approval)
  const {me}=useWorkspace()
  const pending=useRef<AbortController|null>(null)
  useEffect(()=>()=>pending.current?.abort(),[])
  return async (node:NodeInfo,feature:Feature,body:unknown,target?:NodeInfo)=>{
    if(pending.current||!isCurrentSession(me.id))return null
    const controller=new AbortController()
    pending.current=controller
    try {
      const grants=await new Promise<string[]|null>(resolve=>request({node,target,feature,body,signal:controller.signal,resolve}))
      return !controller.signal.aborted&&isCurrentSession(me.id)?grants:null
    } finally {pending.current=null}
  }
}

export function useWrite() {
  const confirm=useWriteApproval()
  return async (node:NodeInfo,feature:Action,body:unknown)=>{
    const approvals=await confirm(node,feature,body)
    if(!approvals)return false
    await post(nodePath(node,feature),body,{revision:node.revision,approval:approvals[0],verify:false})
    return true
  }
}

export function WriteApprovalProvider({children}:{children:ReactNode}) {
  const [pending,setPending]=useState<Request|null>(null)
  const active=useRef<Request|null>(null)
  const ask=useCallback((request:Request)=>{
    if(active.current||request.signal.aborted){request.resolve(null);return}
    active.current=request
    setPending(request)
  },[])
  const finish=useCallback((r:Request,value:string[]|null)=>{
    if(active.current!==r)return
    active.current=null
    setPending(null)
    r.resolve(value)
  },[])
  useEffect(()=>{
    if(!pending)return
    const cancel=()=>finish(pending,null)
    if(pending.signal.aborted)cancel()
    pending.signal.addEventListener('abort',cancel,{once:true})
    return ()=>{
      pending.signal.removeEventListener('abort',cancel)
      pending.resolve(null)
    }
  },[pending,finish])
  return <Approval.Provider value={ask}>{children}
    {pending&&<ApprovalDialog request={pending} finish={value=>finish(pending,value)}/>}
  </Approval.Provider>
}

function Commands({review}:{review:Review}){
  const sftp=review.protocol==='SFTP'
  return <details className="write-commands">
    <summary><ChevronDown/>{sftp?'查看 SFTP 操作':'查看执行命令'}</summary>
    {sftp&&<p>通过 SFTP 协议操作文件。尖括号内表示执行时生成的名称或句柄，文件正文已省略。</p>}
    <pre className="resolved-commands" dir="ltr" tabIndex={0}>{review.commands.join('\n')}</pre>
    {review.steps?.map((step,i)=><details key={i}>
      <summary><ChevronDown/>{step.access==='write'?'写 · 固定脚本':i===0?'读 · 写前检查':'读 · 写后核对'}</summary>
      <pre dir="ltr" tabIndex={0}>{step.script}</pre>
      {step.input&&<><p>标准输入 · 每行一个参数</p><pre dir="ltr">{step.input}</pre></>}
    </details>)}
  </details>
}

function ReviewFields({fields}:{fields:Review['fields']}){
  const ref=useRef<HTMLDListElement>(null)
  const hint=useId()
  const [scrollable,setScrollable]=useState(false)
  useLayoutEffect(()=>{
    const list=ref.current!
    const measure=()=>setScrollable(list.scrollHeight>list.clientHeight+1)
    const observer=new ResizeObserver(measure)
    observer.observe(list)
    measure()
    return ()=>observer.disconnect()
  },[fields])
  return <div>
    <dl ref={ref} className="write-fields" tabIndex={scrollable?0:undefined} aria-label="操作范围" aria-describedby={scrollable?hint:undefined}>
      {fields.map((field,i)=><div key={i}><dt>{field.label}</dt>
        <dd>{field.path?<LiteralPath value={field.value}/>:field.value}</dd></div>)}
    </dl>
    {scrollable&&<p id={hint} className="write-scroll-hint">共 {fields.length} 项，滚动查看完整范围</p>}
  </div>
}

function ApprovalDialog({request,finish}:{request:Request;finish:(value:string[]|null)=>void}){
  const {node,target,feature,body}=request
  const {hosts}=useWorkspace()
  const [review,setReview]=useState<Review>()
  const [expired,setExpired]=useState(false)
  const [error,setError]=useState('')
  const stale=[node,target].some(ref=>ref&&!hosts.some(h=>h.id===ref.id&&h.revision===ref.revision&&!h.disabled))
  useEffect(()=>{
    const controller=new AbortController()
    const {signal}=controller
    post<Review>(nodePath(node,feature+'/preview'),body,{revision:node.revision,signal,verify:false}).then(r=>{
      if(!completeReview(r,feature,body)){
        throw new Error('未获得可核对的执行计划，已阻止写入')
      }
      if(!signal.aborted)setReview(r)
    }).catch(err=>{if(!signal.aborted)setError(message(err))})
    return ()=>controller.abort()
  },[node,feature,body])
  useEffect(()=>{
    if(!review)return
    const timer=setTimeout(()=>setExpired(true),Math.max(0,Date.parse(review.expires)-serverNow()))
    return ()=>clearTimeout(timer)
  },[review])
  function confirm(){
    if(!review||expired||stale||request.signal.aborted)return
    if(Date.parse(review.expires)<=serverNow()){setExpired(true);return}
    finish(review.confirmations)
  }
  return <Modal title={<span className="write-title"><ShieldCheck/>确认操作{review&&' · '+review.title}</span>}
    description={review?.node||node.name} className="write-review" onClose={()=>finish(null)} wide>
    <div className="form-stack" aria-live="polite">
      {!review&&!error&&!stale&&<Loading label="正在核对写入范围"/>}
      {review&&<>
        <ReviewFields fields={review.fields}/>
        <Notice tone="warning">{review.impact}</Notice>
        <Commands review={review}/>
      </>}
      {stale?<Notice tone="error">节点配置或访问权限已变更，请关闭后重新选择。</Notice>:
        expired?<Notice tone="warning">预览已失效，请关闭并重新核对目标。</Notice>:error&&<Notice tone="error">{error}</Notice>}
    </div>
    <Actions>
      <Button onClick={()=>finish(null)}>取消</Button>
      <Button variant="danger" disabled={!review||expired||stale} onClick={confirm}>
        {review?.confirmLabel||'确认执行'}
      </Button>
    </Actions>
  </Modal>
}
