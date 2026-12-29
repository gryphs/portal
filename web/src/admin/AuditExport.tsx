import { useEffect, useRef, useState } from 'react'
import { Download, LoaderCircle } from 'lucide-react'
import { message, post } from '../api'
import { bytes, dateTime, download } from '../format'
import type { AuditEvent } from '../model'
import { localChecksum } from '../operations/files/checksum'
import { Actions, Button, CopyButton, Modal, Notice } from '../ui'

export type AuditFilter={q:string;result:string;from:string;until:string}
type Receipt={complete:boolean;count:number;digest:string;size:number;first:number;last:number;problem?:{message:string}}

async function collect(filter:AuditFilter,signal:AbortSignal,status:(v:string)=>void){
  const response=await post<Response>('audit/export',filter,{stream:true,signal})
  const incomplete=new Error('未收到完整导出结果。请重新导出或缩小筛选范围。')
  if(!response.body||response.headers.get('Content-Type')!=='application/x-ndjson')throw incomplete
  let size=0
  let last=0
  const reader=response.body.getReader()
  const parts:BlobPart[]=[]
  try{
    while(true){
      const {value,done}=await reader.read()
      if(done)break
      size+=value.length
      if(size>128*1024*1024+1024)throw incomplete
      parts.push(value)
      if(performance.now()-last>120){
        last=performance.now()
        status('正在接收 · '+bytes(size))
      }
    }
  }finally{await reader.cancel().catch(()=>{})}
  signal.throwIfAborted()
  const blob=new Blob(parts)
  parts.length=0
  // The final ASCII line is a transport receipt. Keep the event bytes
  // unchanged for verification and remove the receipt from the saved file.
  const tail=await blob.slice(-1024).text()
  if(!tail.endsWith('\n'))throw incomplete
  const line=tail.slice(tail.lastIndexOf('\n',tail.length-2)+1)
  let receipt:Receipt
  try{receipt=JSON.parse(line)}catch{throw incomplete}
  if(receipt?.problem?.message)throw new Error(receipt.problem.message)
  if(!receipt?.complete||!Number.isSafeInteger(receipt.size)||receipt.size<0||receipt.size+line.length!==size||
    !Number.isSafeInteger(receipt.count)||receipt.count<0||receipt.count>100000||!/^[a-f0-9]{64}$/.test(receipt.digest))throw incomplete
  if(!receipt.count)throw new Error('没有符合筛选条件的记录')
  const content=blob.slice(0,receipt.size,'application/x-ndjson')
  status('正在核验 SHA-256')
  const local=await localChecksum(content,signal,fraction=>status('正在核验 · '+Math.round(100*fraction)+'%'))
  if(local.digest!==receipt.digest)throw new Error('导出文件摘要不一致，已取消保存')
  return {receipt,content}
}

export function AuditExport({events,filter,resultLabel,close}:{events:AuditEvent[];filter:AuditFilter;resultLabel:string;close:()=>void}){
  const [scope,setScope]=useState('all')
  const [busy,setBusy]=useState('')
  const [error,setError]=useState('')
  const [proof,setProof]=useState<Receipt>()
  const pending=useRef<AbortController|null>(null)
  useEffect(()=>()=>pending.current?.abort(),[])
  const all=scope==='all'
  async function run(){
    if(pending.current||!events.length)return
    if(!all){
      download(new Blob([JSON.stringify(events,null,2)],{type:'application/json'}),'portal-audit-page-'+events[0].seq+'.json')
      close()
      return
    }
    const controller=new AbortController()
    pending.current=controller
    setBusy('正在读取已保留的记录');setError('')
    try{
      const {receipt,content}=await collect(filter,controller.signal,setBusy)
      controller.signal.throwIfAborted()
      download(content,'portal-audit-'+receipt.first+'-'+receipt.last+'.jsonl')
      setProof(receipt)
    }catch(err){
      if(!controller.signal.aborted)setError(message(err))
    }finally{pending.current=null;setBusy('')}
  }
  return <Modal title="导出审计记录" description="文件可能含有主机、账号、IP 和路径等敏感信息，请妥善保管。" onClose={close} locked={!!busy}>
    {proof?<div className="form-stack">
      <Notice tone="positive">已核验 SHA-256，已向浏览器提交 {proof.count.toLocaleString()} 条事件，共 {bytes(proof.size)}。</Notice>
      <dl className="data-lines">
        <div><dt>事件范围</dt><dd>#{proof.first} – #{proof.last}</dd></div>
        <div><dt>SHA-256</dt><dd className="mono small">{proof.digest}<CopyButton text={proof.digest}/></dd></div>
      </dl>
    </div>:<div className="form-stack">
      <dl className="data-lines">
        <div><dt>关键词</dt><dd>{filter.q||'不限'}</dd></div>
        <div><dt>查询结果</dt><dd>{resultLabel}</dd></div>
        <div><dt>时间范围</dt><dd>{filter.from?dateTime(filter.from,true):'最早记录'} 至 {filter.until?dateTime(new Date(Date.parse(filter.until)-1).toISOString(),true):'最新记录'}</dd></div>
      </dl>
      <div className="policy-choices">
        <label><input type="radio" name="scope" checked={all} disabled={!!busy} onChange={()=>setScope('all')}/>全部匹配记录 · JSON Lines</label>
        <label><input type="radio" name="scope" checked={!all} disabled={!!busy} onChange={()=>setScope('page')}/>当前页 · JSON（{events.length} 条）</label>
      </div>
      {all&&<p className="small muted">从最早到最新导出，最多 100,000 条、128 MiB。逐条验证签名并在本机核对摘要。</p>}
      {busy&&<div className="inline small" role="status"><LoaderCircle className="spin"/>{busy}</div>}
      {error&&<Notice tone="error">{error}</Notice>}
    </div>}
    <Actions>
      {proof?<Button onClick={close}>完成</Button>:<>
        <Button onClick={()=>{pending.current?.abort();close()}}>{busy?'取消导出':'取消'}</Button>
        <Button busy={!!busy} icon={Download} variant="primary" onClick={run}>开始导出</Button>
      </>}
    </Actions>
  </Modal>
}
