import { useEffect, useState } from 'react'
import { Fingerprint, KeyRound, RefreshCw } from 'lucide-react'
import { message, post } from '../api'
import { clock } from '../format'
import { Actions, Button, CopyButton, Field, Modal, Notice, SecretInput, TextInput } from '../ui'

type Pending={secret:string;qr:string;expires:string}
type Props={
  account?:string
  close:()=>void
  showRecovery:(codes:string[])=>void
}

// Both routes share the same short-lived, session-bound enrollment secret.
// It never enters the query cache, URL, browser storage or a remote QR API.
export function Enrollment({account,close,showRecovery}:Props){
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [pending,setPending]=useState<Pending|null>(null)
  const [password,setPassword]=useState('')
  const [code,setCode]=useState('')
  useEffect(()=>{
    if(!pending)return
    const id=setTimeout(()=>{
      setPending(null)
      setCode('')
      setError('绑定已过期，请重新输入密码生成新的二维码。')
    },5*60_000)
    return ()=>clearTimeout(id)
  },[pending])
  async function submit(){
    if(busy)return
    setBusy(true);setError('')
    try{
      if(!pending){
        const next=await post<Pending>('mfa/begin',{password})
        setPending(next)
        setPassword('')
      }else{
        const {codes}=await post<{codes:string[]}>('mfa/confirm',{code})
        showRecovery(codes)
      }
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  const title=pending?'绑定验证器':'启用两步验证'
  const note=pending?'用支持 TOTP 的验证器扫描二维码，或手动输入下方密钥。':account?
    '平台要求 '+account+' 绑定验证器。完成绑定并保存恢复码后，请重新登录。':
    '绑定后本账号的所有登录会话及关联终端会立即断开。'
  const form=<form onSubmit={e=>{e.preventDefault();void submit()}}>
    <div className="form-stack">
      {!pending?<Field label="平台密码">
        <SecretInput autoFocus required icon={KeyRound} value={password} autoComplete="current-password" onChange={e=>setPassword(e.target.value)}/>
      </Field>:<>
        <div className="qr-box">
          <img src={pending.qr} alt="TOTP 绑定二维码" width={204} height={204}/>
          <div className="pin-value"><code>{pending.secret}</code><CopyButton label="复制绑定密钥" text={pending.secret}/></div>
          <span className="small muted">请于 {clock(pending.expires)} 前完成验证</span>
        </div>
        <Field label="验证器动态口令">
          <TextInput autoFocus autoComplete="one-time-code" icon={Fingerprint} placeholder="输入 6 位动态口令"
            inputMode="numeric" maxLength={6} required value={code} onChange={e=>setCode(e.target.value.trim())}/>
        </Field>
        <Button size="sm" variant="ghost" icon={RefreshCw} disabled={busy} onClick={()=>{
          setError('');setPending(null);setCode('')
        }}>重新绑定</Button>
      </>}
      {error&&<Notice tone="error">{error}</Notice>}
    </div>
    <Actions>
      <Button onClick={close} disabled={busy}>{account?'退出登录':'取消'}</Button>
      <Button busy={busy} type="submit" variant="primary" disabled={!!pending&&!/^\d{6}$/.test(code)}>{pending?'验证并启用':'下一步'}</Button>
    </Actions>
  </form>
  if(account)return <div className="enroll-first">
    <div className="auth-title">
      <div className="auth-tag"><span/> TWO-FACTOR AUTHENTICATION</div>
      <h1>{title}</h1>
      <p>{note}</p>
    </div>
    {form}
  </div>
  return <Modal title={title} onClose={close} locked={busy} description={note}>{form}</Modal>
}

export type FactorProof={password:string;code:string}
export function FactorFields({value,onChange,allowRecovery=false}:{value:FactorProof;onChange:(value:FactorProof)=>void;allowRecovery?:boolean}){
  return <>
    <Field label="平台密码">
      <SecretInput required icon={KeyRound} value={value.password} autoComplete="current-password" onChange={e=>onChange({...value,password:e.target.value})}/>
    </Field>
    <Field label={allowRecovery?'动态口令或恢复码':'验证器动态口令'} hint={!allowRecovery?'同一口令只能使用一次。若刚刚登录，请等待口令刷新。':undefined}>
      <TextInput autoComplete="one-time-code" icon={Fingerprint} placeholder={allowRecovery?'输入口令或一次性恢复码':'输入 6 位动态口令'}
        inputMode={allowRecovery?'text':'numeric'} maxLength={allowRecovery?64:6} pattern={allowRecovery?undefined:'[0-9]{6}'}
        required value={value.code} onChange={e=>onChange({...value,code:e.target.value.trim()})}/>
    </Field>
  </>
}
