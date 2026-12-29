import { useEffect, useRef, useState } from 'react'
import { ArrowLeft, ArrowRight, RefreshCw, SendToBack, SquareTerminal } from 'lucide-react'
import type { TabNode } from 'react-resizable-panels'
import { toast } from 'sonner'
import { connection, cx } from '../format'
import { canManage } from '../model'
import { Actions, Button, Field, Modal, Notice, Select } from '../ui'
import { useWorkspace } from '../workspace'
import { standard, validCommand } from './commandText'
import type { Phase, Target } from './engine'
import './multi.css'

export interface Review {line:string;valid:()=>boolean;fill:(value:string)=>boolean}
type Row={id:string;title:string;target:Target;reason:string}
type Reviewed=Row&{check:Review}
type Props={
  tabs:TabNode<Target>[]
  phases:Record<string,Phase>
  flags:Record<string,{locked?:boolean}>
  review:(id:string)=>Review|undefined
  close:()=>void
}

// One deliberate paste per selected terminal. Never starts a new SSH
// session, mirrors subsequent input, sends Enter, or retries a partial send.
export function MultiFill({tabs,phases,flags,review,close}:Props){
  const {hosts,me}=useWorkspace()
  const [picked,setPicked]=useState<string[]>([])
  const [text,setText]=useState('')
  const [checks,setChecks]=useState<Reviewed[]>()
  const [confirmed,setConfirmed]=useState(false)
  const [stale,setStale]=useState(false)
  const [error,setError]=useState('')
  const submitted=useRef(false)
  const rows:Row[]=tabs.map(tab=>{
    const target=tab.data
    const host=hosts.find(h=>h.id===target.id)
    const reason=!host||host.disabled||host.revision!==target.revision||!canManage(me.profile,target.id)?
      '配置已变化':phases[tab.id]!=='open'?'未连接':flags[tab.id]?.locked?'输入已锁定':''
    return {id:tab.id,title:tab.title||target.name,target,reason}
  })
  const chosen=rows.filter(row=>picked.includes(row.id))
  const valid=picked.length>=2&&picked.length===chosen.length&&!chosen.some(row=>row.reason)&&validCommand(text)
  const changed=!!checks&&(!valid||checks.some(check=>!chosen.some(row=>row.id===check.id&&row.target.id===check.target.id&&row.target.revision===check.target.revision)))
  useEffect(()=>{
    if(!checks)return
    const expire=window.setTimeout(()=>setStale(true),60_000)
    const timer=window.setInterval(()=>{
      if(checks.some(row=>!row.check.valid()))setStale(true)
    },400)
    return ()=>{clearTimeout(expire);clearInterval(timer)}
  },[checks])
  function back(){
    setChecks(undefined);setError('');setConfirmed(false);setStale(false)
    setPicked(chosen.filter(r=>!r.reason).map(r=>r.id))
  }
  function preview(){
    if(!valid)return
    setConfirmed(false);setStale(false);setError('')
    const data:Reviewed[]=[]
    for(const row of chosen){
      const check=review(row.id)
      if(!check){
        setChecks(undefined)
        setError(row.title+' 暂时无法核对。请退出全屏程序、等待输出停止，并确认连接正常。')
        return
      }
      data.push({...row,check})
    }
    setChecks(data)
  }
  function send(){
    if(!checks||!confirmed||submitted.current||stale||changed)return
    if(checks.some(row=>!row.check.valid())){setStale(true);return}
    submitted.current=true
    let count=0
    try{
      for(const row of checks){
        if(!row.check.fill(text))break
        count++
      }
    }finally{
      close()
      if(count===checks.length)toast.success('已向 '+count+' 个终端填入文本，请逐个核对后按回车')
      else toast.warning('部分终端未收到文本，请逐个检查输入行，不会自动重试')
    }
  }
  const invalid=!!text&&!validCommand(text)
  return <Modal title={checks?'核对各终端的输入行':'多终端填入'} wide className="multi-fill" onClose={close}
      description={checks?'以下为每个终端光标所在行的快照。远端程序可自行显示任意文字。':'一次填入同一行文本，不附加回车。填入后各终端独立操作。'}>
    {checks?<>
      <div className="multi-command"><SquareTerminal/><code dir="ltr">{text}</code></div>
      <div className="multi-targets">{checks.map(row=><div key={row.id}>
        <div className="multi-id"><b>{row.title}</b><span>{connection(row.target)}</span></div>
        <code dir="ltr" className="multi-preview">{row.check.line||'（空行）'}</code>
      </div>)}</div>
      {stale||changed?<Notice tone="warning">预览已超时、终端状态或输出已变化，请重新核对。</Notice>:<>
        <Notice tone="warning">编辑器、密码输入框等程序可能立即使用这些字符。请核对目标、提示符和已有输入。</Notice>
        <label className="check-row"><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/>已确认每个终端都在等待输入命令</label>
      </>}
      <Actions>
        <Button icon={ArrowLeft} variant="ghost" onClick={back}>返回</Button><span className="grow"/>
        {stale||changed?<Button icon={RefreshCw} variant="primary" onClick={changed?back:preview}>重新核对</Button>:
          <Button icon={SendToBack} variant="primary" disabled={!confirmed} onClick={send}>填入 {checks.length} 个终端</Button>}
      </Actions>
    </>:<>
      <div className="row multi-heading">
        <b>单行文本</b>
        <Select label="选择内置命令" value="" choices={[['','选择内置命令'],...standard.map((cmd):[string,string]=>[cmd.text,cmd.name])]} onChange={value=>{if(value)setText(value)}}/>
      </div>
      <Field label="" hint={invalid?'请使用最多 1024 个可见字符，不能包含换行和控制字符。':'请勿填入口令、密钥或令牌。'}>
        <textarea className="text-area mono" dir="ltr" aria-label="多终端文本" spellCheck={false} autoCorrect="off" autoComplete="off" autoCapitalize="off"
          value={text} onChange={e=>setText(e.target.value)} placeholder="例如 uptime" maxLength={2048} aria-invalid={invalid}/>
      </Field>
      <div className="row multi-heading">
        <b>选择目标终端</b><span className="small muted">已选 {picked.length} · 可选 2 至 8 个</span>
      </div>
      <div className="multi-targets">{rows.map((row,i)=>{
        const checked=picked.includes(row.id)
        const disabled=!checked&&(!!row.reason||picked.length>=8)
        return <label key={row.id} className={cx(checked&&'selected',disabled&&'disabled')}>
          <input type="checkbox" aria-label={'选择终端 '+(i+1)+' '+row.title} checked={checked} disabled={disabled}
            onChange={()=>{setError('');setPicked(list=>checked?list.filter(id=>id!==row.id):[...list,row.id])}}/>
          <div className="multi-id"><b>{row.title}</b><span>{connection(row.target)}</span></div>
          {row.reason?<small className="muted">{row.reason}</small>:<kbd>{i+1}</kbd>}
        </label>
      })}</div>
      {error&&<Notice tone="error">{error}</Notice>}
      <Actions><Button onClick={close}>取消</Button>
        <Button icon={ArrowRight} disabled={!valid} variant="primary" onClick={preview}>核对输入行</Button>
      </Actions>
    </>}
  </Modal>
}
