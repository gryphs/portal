import { QueryClient } from '@tanstack/react-query'
import type { NodeInfo, Session } from './model'

export const queries = new QueryClient({
  defaultOptions: {
    queries: { staleTime: 10_000, gcTime: 120_000, refetchOnWindowFocus: false, retry: false },
    mutations: { retry: false, gcTime: 0 },
  },
})

export class APIError extends Error {
  code: string
  status: number
  retryAfter: number
  constructor(code: string, message: string, status = 0, retryAfter = 0) {
    super(message)
    this.code = code
    this.status = status
    this.retryAfter = retryAfter
  }
}
let csrf = ''
let sessionID = ''
let promptForProof: (() => Promise<boolean>) | null = null
let clockOffset = 0
export function configureSession(session: Session | null) {
  csrf = session?.csrf || ''
  sessionID = session?.id || ''
  clockOffset = session ? Date.parse(session.serverTime) - Date.now() : 0
}
export const isCurrentSession=(id:string)=>!!id&&sessionID===id
export function serverNow(){ return Date.now() + clockOffset }
export function registerProofPrompt(fn: (() => Promise<boolean>) | null) { promptForProof = fn }
export function message(error: unknown) {
  return error instanceof Error ? error.message : '操作未完成，请稍后再试'
}
export function needsRefresh(error:unknown) {
  return error instanceof APIError && ['conflict','partial','uncertain'].includes(error.code)
}
function missingReceipt(){
  return new APIError('uncertain','写入结果待核实，未收到完整回执。请刷新并核对节点后再操作。')
}
function hasProblem(body:unknown):body is {code:string;message:string}{
  return !!body&&typeof body==='object'&&'code' in body&&typeof body.code==='string'&&!!body.code&&
    'message' in body&&typeof body.message==='string'&&!!body.message
}

interface Options {
  method?: string
  body?: unknown
  signal?: AbortSignal
  revision?: number
  verify?: boolean
  quiet?: boolean
  stream?: boolean
  approval?: string
}

function failure(raw: unknown, status: number, quiet?: boolean, retry?: string|null) {
  const err = raw as {code?: string; message?: string} | undefined
  if (!quiet && (err?.code === 'expired' || err?.code === 'csrf')) {
    document.dispatchEvent(new CustomEvent('portal:expired'))
  }
  const seconds=status===429?Number(retry):0
  return new APIError(err?.code || 'http', err?.message || `服务请求失败（${status}）`, status,
    Number.isSafeInteger(seconds)&&seconds>0&&seconds<=300?seconds:0)
}

export async function api<T = void>(path: string, opts: Options = {}): Promise<T> {
  const method = opts.method || 'GET'
  const headers: Record<string, string> = { Accept: 'application/json' }
  const sessionAtStart = csrf
  if(sessionID)headers['X-Portal-Session']=sessionID
  if (method !== 'GET') {
    headers['X-Portal-CSRF'] = csrf
    headers['Content-Type'] = 'application/json'
  }
  if (opts.revision != null) headers['X-Portal-Revision'] = String(opts.revision)
  if(opts.approval)headers['X-Portal-Confirmation']=opts.approval
  let res: Response
  try {
    res = await fetch('/api/' + path, {
      method, headers, signal: opts.signal, credentials: 'same-origin',
      cache: 'no-store', redirect: 'error',
      body: method !== 'GET' ? JSON.stringify(opts.body ?? {}) : undefined,
    })
  } catch (error) {
    if (opts.signal?.aborted) throw error
    if(opts.approval)throw missingReceipt()
    throw new APIError('network','无法连接 Portal，请检查网络和 HTTPS 证书')
  }
  if(sessionAtStart!==csrf){
    void res.body?.cancel().catch(()=>{})
    throw new APIError('expired','当前页面的会话已切换')
  }
  // Confirmed writes return 204. A relay must send a final digest over
  // its progress stream. A generic 2xx page cannot acknowledge either.
  if(opts.approval&&res.ok&&res.status!==(opts.stream?200:204)){
    void res.body?.cancel().catch(()=>{})
    throw missingReceipt()
  }
  if (res.ok && opts.stream) return res as T
  if (res.status === 204) return undefined as T
  const body = await res.json().catch(() => undefined)
  if(sessionAtStart!==csrf)throw new APIError('expired','当前页面的会话已切换')
  if(opts.approval&&!hasProblem(body))throw missingReceipt()
  if (!res.ok) {
    const err = failure(body, res.status, opts.quiet || sessionAtStart !== csrf, res.headers.get('Retry-After'))
    // Only the pre-operation proof gate can cause a repeat. A transport
    // failure never triggers replay of an SSH operation.
    if (err.code === 'verify' && !opts.approval && opts.verify !== false && sessionAtStart === csrf && !opts.signal?.aborted && promptForProof && await promptForProof()) {
      if (sessionAtStart !== csrf) throw new APIError('expired', '会话已切换，请重新确认')
      return api<T>(path, { ...opts, verify: false })
    }
    throw err
  }
  if (body === undefined) throw new APIError('format', '平台返回了无效的数据')
  return body as T
}
export const post = <T = void>(path: string, body?: unknown, opts?: Options) =>
  api<T>(path, { ...opts, body, method: 'POST' })
export const put = <T = void>(path: string, body: unknown) => api<T>(path, { body, method: 'PUT' })
export const remove = (path: string, body?: unknown) => api(path, { body, method: 'DELETE' })
export const nodePath = (node: NodeInfo, feature: string) => 'hosts/' + node.id + '/' + feature
export const nodePost = <T = void>(node: NodeInfo, feature: string, body: unknown, signal?: AbortSignal) =>
  post<T>(nodePath(node, feature), body, { revision: node.revision, signal })

export function upload(node: NodeInfo, path: string, file: File, digest:string, approval:string, progress: (fraction: number) => void, signal: AbortSignal): Promise<void> {
  const original = csrf
  return new Promise<void>((resolve, reject) => {
    if (signal.aborted) { reject(new Error('上传已取消')); return }
    const req = new XMLHttpRequest()
    const abort = () => req.abort()
    signal.addEventListener('abort', abort, { once: true })
    req.open('POST', '/api/' + nodePath(node, 'files/upload') + '?path=' + encodeURIComponent(path))
    req.setRequestHeader('X-Portal-Session', sessionID)
    req.setRequestHeader('X-Portal-CSRF', csrf)
    req.setRequestHeader('X-Portal-Revision', String(node.revision))
    req.setRequestHeader('Content-Type', 'application/octet-stream')
    req.setRequestHeader('X-Portal-SHA256',digest)
    req.setRequestHeader('X-Portal-Confirmation',approval)
    req.responseType = 'json'
    req.upload.onprogress = e => { if (e.lengthComputable) progress(e.loaded / e.total) }
    req.onload = () => {
      if(req.status!==204){
        reject(req.status>=400&&hasProblem(req.response)?failure(req.response,req.status,original!==csrf,req.getResponseHeader('Retry-After')):missingReceipt())
        return
      }
      if(original!==csrf||signal.aborted){reject(new Error('传输已中止，请检查文件状态'));return}
      if(req.getResponseHeader('X-Portal-SHA256')!==digest){
        reject(new APIError('uncertain','未收到一致的校验结果，请检查远端文件'));return
      }
      resolve()
    }
    req.onerror = () => reject(missingReceipt())
    req.onabort = () => reject(new Error('上传已取消'))
    req.onloadend = () => signal.removeEventListener('abort', abort)
    req.send(file)
  })
}

export function downloadFile(node:NodeInfo, path:string, version:string, signal:AbortSignal, progress:(fraction:number)=>void):Promise<Blob>{
  const original=csrf
  return new Promise((resolve,reject)=>{
    if(signal.aborted){reject(new Error('下载已取消'));return}
    const req=new XMLHttpRequest()
    const abort=()=>req.abort()
    signal.addEventListener('abort',abort,{once:true})
    req.open('GET','/api/'+nodePath(node,'files/download')+'?'+new URLSearchParams({path,version}))
    req.setRequestHeader('X-Portal-Session',sessionID)
    req.setRequestHeader('X-Portal-Revision',String(node.revision))
    req.responseType='blob'
    req.onprogress=e=>{if(e.lengthComputable&&e.total>0)progress(e.loaded/e.total)}
    req.onload=async()=>{
      const blob=req.response as Blob
      if(req.status===200&&blob.type==='application/octet-stream'&&blob.size===Number(req.getResponseHeader('Content-Length'))){
        if(original!==csrf||signal.aborted){reject(new Error('下载已取消'));return}
        resolve(blob)
        return
      }
      let data:unknown
      try{data=JSON.parse(await blob.slice(0,8192).text())}catch{ /* Truncated data must never be published. */ }
      reject(failure(data,req.status,original!==csrf,req.getResponseHeader('Retry-After')))
    }
    req.onerror=()=>reject(new APIError('network','下载中断，请刷新后重试'))
    req.onabort=()=>reject(new Error('下载已取消'))
    req.onloadend=()=>signal.removeEventListener('abort',abort)
    req.send()
  })
}

export interface RelayProgress { phase:'copy'|'verify'; completed:number; total:number }
type RelayMessage=RelayProgress | {phase:'done';digest:string} | {phase:'failed';problem:{code:string;message:string}}

// A 200 response means streaming started. A transfer succeeds only after
// the server publishes the verified destination and sends the final digest.
export async function relayFile(node:NodeInfo,target:NodeInfo,source:string,destination:string,version:string,
  approval:string,signal:AbortSignal,progress:(value:RelayProgress)=>void):Promise<string>{
  const response=await post<Response>(nodePath(node,'files/relay'),{
    target:target.id,targetRevision:target.revision,source,destination,version,
  },{stream:true,revision:node.revision,signal,approval,verify:false})
  if (!response.body||!response.headers.get('Content-Type')?.startsWith('application/x-ndjson'))throw missingReceipt()
  const reader=response.body.pipeThrough(new TextDecoderStream()).getReader()
  let rest=''
  try{
    while (true) {
      const {done,value}=await reader.read()
      if (done) break
      rest+=value
      const events=rest.split('\n')
      rest=events.pop()!
      if(rest.length>8192)break
      for(const line of events){
        if(!line)continue
        const update:RelayMessage=JSON.parse(line)
        if(update.phase==='failed'&&hasProblem(update.problem))throw new APIError(update.problem.code,update.problem.message)
        if(update.phase==='done'&&typeof update.digest==='string'&&/^[a-f0-9]{64}$/.test(update.digest))return update.digest
        if(update.phase!=='copy'&&update.phase!=='verify')throw missingReceipt()
        progress(update)
      }
    }
  }catch(e){
    if(e instanceof APIError)throw e
  }finally{
    await reader.cancel().catch(()=>{})
  }
  throw missingReceipt()
}
