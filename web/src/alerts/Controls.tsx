import { useState } from 'react'
import { BellOff, Cpu, HardDrive, MemoryStick } from 'lucide-react'
import { toast } from 'sonner'
import { message, nodePost, put } from '../api'
import { dateTime } from '../format'
import { Actions, Button, Field, Modal, Notice, Select, TextInput } from '../ui'
import { useWorkspace } from '../workspace'
import { refreshAlerts, type Rules, type Silence } from './data'

type Close={close:()=>void}
export function RulePanel({initial,close,editable}:{initial:Rules;editable:boolean}&Close){
  const [values,setValues]=useState({...initial})
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const changed=Object.keys(values).some(k=>values[k as keyof Rules]!==initial[k as keyof Rules])
  async function save(){
    if(!editable||busy||!changed)return
    setBusy(true);setError('')
    try{
      await put('alerts/rules',values)
      toast.success('已更新平台告警规则')
      void refreshAlerts()
      close()
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title="告警规则" onClose={close} locked={busy} wide description={editable?'规则适用于所有启用的节点，保存后从下一轮采样开始计算。':'规则适用于全部启用的节点，由平台管理员统一设置。'}>
    <form onSubmit={e=>{e.preventDefault();void save()}}>
      <div className="form-stack">
        <h3>资源使用率阈值</h3>
        <div className="alert-thresholds">
          {([['cpu','CPU',Cpu],['memory','内存',MemoryStick],['disk','根分区',HardDrive]] as const).map(([field,label,Icon])=>
            <Field label={label+' (%)'} key={field}>
              <TextInput icon={Icon} disabled={!editable} type="number" inputMode="numeric" min={10} max={100} required
                value={values[field]||''} onChange={e=>setValues({...values,[field]:Number(e.target.value)})}/>
            </Field>)}
        </div>
        <div className="form-columns">
          <Field label="连续达到阈值" hint="1–10 次有效采样">
            <TextInput disabled={!editable} type="number" min={1} max={10} required value={values.consecutive||''}
              onChange={e=>setValues({...values,consecutive:Number(e.target.value)})}/>
          </Field>
          <Field label="连续离线" hint="1–6 次连接失败">
            <TextInput disabled={!editable} type="number" min={1} max={6} required value={values.offline||''}
              onChange={e=>setValues({...values,offline:Number(e.target.value)})}/>
          </Field>
        </div>
        <Notice>资源使用率连续两次回落到阈值以下至少 3 个百分点，告警自动结束。连接恢复后离线告警立即结束。SSH 指纹、凭据或网段校验受阻会立即触发，不受静默影响。</Notice>
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions>
        <Button onClick={close} disabled={busy}>{editable?'取消':'关闭'}</Button>
        {editable&&<Button busy={busy} variant="primary" type="submit" disabled={!changed}>保存规则</Button>}
      </Actions>
    </form>
  </Modal>
}

export function SilencePanel({initialHost,existing,close}:{initialHost?:string;existing:Silence[]}&Close){
  const {hosts}=useWorkspace()
  // Capture the target revision when selected. A background refetch must
  // not silently retarget an open confirmation.
  const [node,setNode]=useState(()=>hosts.find(h=>h.id===initialHost))
  const [minutes,setMinutes]=useState('30')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const current=existing.find(m=>m.host===node?.id)
  const changed=node&&hosts.find(h=>h.id===node.id)?.revision!==node.revision
  async function save(){
    if(!node||busy||changed)return
    setBusy(true);setError('')
    try{
      await nodePost(node,'alerts/silence',{minutes:Number(minutes),previous:current?.id||''})
      toast.success(minutes==='0'?'已结束维护静默':'已设置维护静默')
      void refreshAlerts()
      close()
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title="维护静默" onClose={close} locked={busy} description="维护期间继续记录告警，普通事件暂不计入待处理数量。">
    <form onSubmit={e=>{e.preventDefault();void save()}}>
      <div className="form-stack">
        <Field label="目标节点">
          <Select label="静默节点" value={node?.id||''} onChange={v=>{setNode(hosts.find(h=>h.id===v));setMinutes('30');setError('')}} choices={[
            ['','选择一个已启用节点'],...hosts.filter(h=>!h.disabled).map((h):[string,string]=>[h.id,h.name+' · '+h.address]),
          ]}/>
        </Field>
        {current&&<p className="small muted">当前静默至 {dateTime(current.until,true)}，选择其他时长将从现在起重新计算。</p>}
        <Field label="静默时长">
          <Select label="静默时长" value={minutes} onChange={setMinutes} choices={[
            ['30','30 分钟'],['120','2 小时'],['480','8 小时'],['1440','24 小时'],...(current?[['0','立即结束'] as [string,string]]:[]),
          ]}/>
        </Field>
        <Notice>仅影响此节点在平台内的提醒。SSH 校验受阻依然会通知，采集、权限和终端连接保持不变。</Notice>
        {changed&&<Notice tone="warning">节点已变更，请关闭窗口后重新选择。</Notice>}
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions><Button onClick={close} disabled={busy}>取消</Button>
        <Button icon={BellOff} busy={busy} variant="primary" type="submit" disabled={!node||changed}>{minutes==='0'?'结束静默':'确认静默'}</Button>
      </Actions>
    </form>
  </Modal>
}
