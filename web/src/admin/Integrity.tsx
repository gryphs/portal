import { useEffect, useRef, useState } from 'react'
import { FileDown, FileUp, ShieldAlert, ShieldCheck } from 'lucide-react'
import { message, post } from '../api'
import { dateTime, download } from '../format'
import { Button, CopyButton, Notice } from '../ui'

interface Report {
  first:number
  count:number
  checked?:number
  verifiedAt:string
  checkpoint:{seq:number;signature:string;format:'portal.audit.v1'}
}

async function readPoint(file:File){
  const invalid=new Error('请选择 Portal 导出的检查点 JSON 文件，最多 1 KiB。')
  if(!file.size||file.size>1024)throw invalid
  const raw=await file.text()
  let value
  try{value=JSON.parse(raw)}catch{throw invalid}
  if(!value||value.format!=='portal.audit.v1'||!Number.isSafeInteger(value.seq)||value.seq<=0||
    typeof value.signature!=='string'||!/^[a-f0-9]{64}$/.test(value.signature)||Object.keys(value).length!==3)throw invalid
  return raw
}

export function Integrity({onChecked}:{onChecked:()=>void}){
  const picker=useRef<HTMLInputElement>(null)
  const pending=useRef<AbortController|null>(null)
  const [report,setReport]=useState<Report>()
  const [error,setError]=useState('')
  const [busy,setBusy]=useState('')
  useEffect(()=>()=>pending.current?.abort(),[])
  async function check(file?:File) {
    if(pending.current)return
    const controller=new AbortController()
    pending.current=controller
    setBusy(file?'compare':'verify')
    setError('');setReport(undefined)
    try{
      const data=file?{checkpoint:await readPoint(file)}:{}
      const next=await post<Report>('audit/verify',data,{signal:controller.signal})
      if(controller.signal.aborted)return
      if(file&&!next.checked)throw new Error('未收到检查点比对结果，请核对平台版本。')
      setReport(next)
      onChecked()
    }catch(err){
      if(!controller.signal.aborted)setError(message(err))
    }finally{
      pending.current=null
      setBusy('')
    }
  }
  function save() {
    if(!report)return
    const point=report.checkpoint
    download(new Blob([JSON.stringify(point,null,2)+'\n'],{type:'application/json'}),'portal-audit-checkpoint-'+point.seq+'.json')
  }
  const Icon=error?ShieldAlert:ShieldCheck
  return <section className="card audit-integrity">
    <div className="audit-integrity-head">
      <span className={'integrity-icon '+(error?'failed':report?'checked':'')}><Icon/></span>
      <div className="grow">
        <h3>{report?'最近一次校验于 '+dateTime(report.verifiedAt,true)+' 通过':error?'校验未通过':busy?'正在验证加密记录和审计链':'审计完整性'}</h3>
        <p>{report?<>{report.checked?'检查点 #'+report.checked+' 与当前历史一致。':'已验证本地记录。'}保留 #{report.first} – #{report.checkpoint.seq}，共 {report.count.toLocaleString()} 条。</>:'校验记录后可保存检查点。用独立保管的检查点核对历史是否连续。'}</p>
      </div>
      <input ref={picker} type="file" hidden accept=".json,application/json" aria-label="选择审计检查点" onChange={e=>{
        const file=e.target.files?.[0]
        e.target.value=''
        if(file)void check(file)
      }}/>
      <div className="inline">
        <Button size="sm" icon={FileUp} disabled={!!busy} busy={busy==='compare'} onClick={()=>picker.current?.click()}>比对检查点</Button>
        <Button size="sm" icon={ShieldCheck} disabled={!!busy} busy={busy==='verify'} onClick={()=>check()} variant="soft">校验完整性</Button>
      </div>
    </div>
    {error&&<Notice tone="error">{error}</Notice>}
    {report&&<div className="audit-proof">
      <div className="grow">
        <div className="inline">链头 <code className="mono">{report.checkpoint.signature}</code><CopyButton text={report.checkpoint.signature} label="复制链头签名"/></div>
        <p>检查点只包含版本、序号和签名。请将文件独立存放，勿与数据库一起回退。</p>
      </div>
      <Button icon={FileDown} size="sm" onClick={save}>保存检查点</Button>
    </div>}
  </section>
}
