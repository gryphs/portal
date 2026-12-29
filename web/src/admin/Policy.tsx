import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { api, message, put, queries } from '../api'
import type { Member, Role } from '../model'
import { Actions, Button, Modal, Notice } from '../ui'
import { useWorkspace } from '../workspace'
import { FactorFields } from './Enrollment'

const scopes={
  optional:'成员自愿启用',
  admins:'仅管理员',
  privileged:'管理员与运维员',
  all:'所有成员',
}
type Scope=keyof typeof scopes
type Policy={requireMFA:Scope;revision:number}
function required(scope:Scope,role:Role){
  return scope==='all'||scope==='admins'&&role==='admin'||scope==='privileged'&&role!=='viewer'
}

function EditPolicy({initial,members,close}:{initial:Policy;members:Member[];close:()=>void}){
  const [scope,setScope]=useState<Scope>(initial.requireMFA)
  const [proof,setProof]=useState({password:'',code:''})
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const enabled=members.filter(m=>!m.disabled)
  const affected=enabled.filter(m=>!m.mfa&&required(scope,m.role)!==required(initial.requireMFA,m.role))
  const pending=enabled.filter(m=>!m.mfa&&required(scope,m.role))
  const changed=initial.requireMFA!==scope
  const loosening=enabled.some(m=>required(initial.requireMFA,m.role)&&!required(scope,m.role))||
    Object.keys(scopes).indexOf(scope)<Object.keys(scopes).indexOf(initial.requireMFA)
  async function submit(){
    if(!changed||busy)return
    setBusy(true);setError('')
    try{
      const data=await put<Policy>('policy',{...proof,requireMFA:scope,revision:initial.revision})
      queries.setQueryData(['policy'],data)
      void queries.invalidateQueries({queryKey:['members']})
      void queries.invalidateQueries({queryKey:['factors']})
      toast.success('已更新平台两步验证策略')
      close()
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title="两步验证策略" description="选择必须绑定验证器的角色。规则同样适用于以后新增的成员。" onClose={close} locked={busy}>
    <form onSubmit={e=>{e.preventDefault();void submit()}}>
      <div className="form-stack">
        <div className="policy-choices" role="radiogroup" aria-label="强制范围">
          {(Object.keys(scopes) as Scope[]).map(key=><label key={key}>
            <input type="radio" name="scope" value={key} checked={scope===key} onChange={()=>setScope(key)}/>
            <span className="grow">{scopes[key]}</span>
            {key===initial.requireMFA&&<span className="label-chip">当前</span>}
            <span className="muted small">{enabled.filter(m=>required(key,m.role)).length} 人</span>
          </label>)}
        </div>
        <Notice tone={changed&&(affected.length>0||loosening)?'warning':'info'}>
          {loosening?'放宽要求后，已绑定的成员仍需使用两步验证。':pending.length?`将有 ${pending.length} 名成员需要在登录时绑定验证器。`:'范围内没有待绑定的成员。'}
          {affected.length>0&&<> 受影响的 {affected.length} 名未绑定成员将被注销，关联的 SSH 终端也会断开。</>}
        </Notice>
        {changed&&<FactorFields value={proof} onChange={setProof}/>}
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions>
        <Button onClick={close} disabled={busy}>取消</Button>
        <Button variant={loosening?'danger':'primary'} type="submit" busy={busy} disabled={!changed}>{loosening?'确认放宽策略':'应用策略'}</Button>
      </Actions>
    </form>
  </Modal>
}

export function PolicyCard({members}:{members?:Member[]}){
  const {me,go}=useWorkspace()
  const policy=useQuery({queryKey:['policy'],queryFn:({signal})=>api<Policy>('policy',{signal}),gcTime:0})
  const [edit,setEdit]=useState<Policy|null>(null)
  const active=members?.filter(m=>!m.disabled)??[]
  const pending=active.filter(m=>m.mfaRequired&&!m.mfa).length
  return <section className="card policy-card">
    <div className="policy-icon"><ShieldCheck/></div>
    <div className="grow">
      <h3>两步验证策略 {policy.data&&<span>{scopes[policy.data.requireMFA]}</span>}</h3>
      <p>{policy.isError?'无法获取策略，请刷新重试。':!me.profile.mfa?'先为自己绑定验证器，即可要求团队成员启用两步验证。':
        members?`已绑定 ${active.filter(m=>m.mfa).length} / ${active.length} 人 · ${pending?pending+' 人待绑定':'无待绑定成员'}`:'正在获取成员状态…'}</p>
    </div>
    {policy.isError?<Button size="sm" onClick={()=>policy.refetch()}>重试</Button>:me.profile.mfa?
      <Button size="sm" disabled={!policy.data||!members} onClick={()=>setEdit(policy.data??null)}>调整策略</Button>:
      <Button size="sm" variant="soft" onClick={()=>go('settings')}>前往绑定 <ChevronRight/></Button>}
    {edit&&members&&<EditPolicy initial={edit} members={members} close={()=>setEdit(null)}/>}
  </section>
}
