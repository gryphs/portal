import { useEffect, useRef, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ArrowLeft, ArrowRight, Check, ChevronDown, Fingerprint, KeyRound, LockKeyhole, Server, ShieldCheck } from 'lucide-react'
import { message, post, put } from '../api'
import { Actions, Button, CopyButton, Field, Modal, Notice, SecretInput, Segments, TextInput, Toggle } from '../ui'
import { connection, cx } from '../format'
import { useWorkspace } from '../workspace'
import type { Host, KeyInfo } from '../model'
import { PrivateKeyInput } from './PrivateKeyInput'
import './nodes.css'

interface Props { node?: Host; rotate?: boolean; onClose: ()=>void }
const keyPaths:Record<string,string> = {
  'ssh-ed25519':'ed25519', 'ssh-rsa':'rsa',
  'ecdsa-sha2-nistp256':'ecdsa','ecdsa-sha2-nistp384':'ecdsa','ecdsa-sha2-nistp521':'ecdsa',
}
export function HostForm({node,rotate,onClose}:Props) {
  const {hosts,refresh}=useWorkspace()
  const [name,setName]=useState(node?.name || '')
  const [address,setAddress]=useState(node?.address || '')
  const [port,setPort]=useState(String(node?.port || 22))
  const [user,setUser]=useState(node?.user || 'root')
  const [group,setGroup]=useState(node?.group || '')
  const [tags,setTags]=useState(node?.tags.join(', ') || '')
  const [note,setNote]=useState(node?.note || '')
  const [disabled,setDisabled]=useState(node?.disabled || false)
  const [replace,setReplace]=useState(!!rotate)
  const [step,setStep]=useState(0)
  const [probe,setProbe]=useState<KeyInfo | null>(null)
  const [verified,setVerified]=useState(false)
  const [known,setKnown]=useState('')
  const [mode,setMode]=useState<'key'|'password'>(node?.mode || 'key')
  const [password,setPassword]=useState('')
  const privateKey=useRef('')
  const [hasKey,setHasKey]=useState(false)
  useEffect(()=>()=>{privateKey.current=''},[])
  const [passphrase,setPassphrase]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const endpoint={address:address.trim(),port:Number(port),user:user.trim()}
  const changed=!!node && (node.address!==endpoint.address || node.port!==endpoint.port || node.user!==endpoint.user)
  const needsAuth=!node || changed || replace
  const changedKey=node && probe && node.fingerprint!==probe.fingerprint
  const pasted=known.trim().split(/\s+/)
  const expected=pasted.length===1?pasted[0]:/^\d+$/.test(pasted[0])?pasted[1]:''
  const pinMatch=!!probe&&expected===probe.fingerprint
  const allowed=verified&&(pinMatch||(!known.trim()&&!changedKey))
  const checkCommand=probe&&Object.hasOwn(keyPaths,probe.type)?
    'ssh-keygen -lf /etc/ssh/ssh_host_'+keyPaths[probe.type]+'_key.pub -E sha256':''
  const groups=Array.from(new Set(hosts.map(n=>n.group).filter(Boolean)))

  function setKey(value:string){
    privateKey.current=value
    setHasKey(!!value)
    setPassphrase('')
    setError('')
  }
  function clearCredentials(){
    setKey('');setPassword('')
  }
  function back(){
    setError('')
    clearCredentials()
    if (step===1) { setVerified(false);setKnown('');setProbe(null) }
    setStep(Math.max(0,step-1))
  }
  async function submit(e:FormEvent) {
    e.preventDefault()
    if(busy)return
    setBusy(true)
    setError('')
    try {
      if (step===0 && needsAuth) {
        const info=await post<KeyInfo>('hosts/probe',endpoint)
        setProbe(info)
        setStep(1)
        return
      }
      if (step===1 && allowed) {setStep(2);return}
      if (needsAuth&&(!allowed||step!==2||!probe||mode==='key'&&!privateKey.current)) return
      const credential=mode==='password'?{mode,password}:{mode,privateKey:privateKey.current,passphrase}
      const data={...endpoint,name:name.trim(),group:group.trim(),tags:tags.split(/[,，]/).map(s=>s.trim()).filter(Boolean),
        note:note.trim(),disabled,fingerprint:probe?.fingerprint || node?.fingerprint,
        revision:node?.revision || 0, credential:needsAuth?credential:undefined}
      const result=node?await put<Host>('hosts/'+node.id,data):await post<Host>('hosts',data)
      refresh()
      onClose()
      toast.success(node?'已更新 '+result.name:'节点 '+result.name+' 已连接')
    } catch (err) {setError(message(err))} finally {setBusy(false)}
  }
  return <Modal title={node?(rotate?'更换 SSH 凭据':'编辑节点'):'添加节点'} onClose={onClose} wide locked={busy} className="node-form">
    {needsAuth && <div className="wizard">
      {['连接信息','核对指纹','SSH 认证'].map((label,i)=><div key={label} className={cx(i===step&&'current',i<step&&'done')}>
        <i>{i<step?<Check/>:i+1}</i>{label}</div>)}
    </div>}
    <form onSubmit={submit}>
      <fieldset className="form-stack" disabled={busy}>
        {step===0 && <>
          <div className="form-columns">
            <Field label="节点名称"><TextInput icon={Server} autoFocus placeholder="例如 新加坡 · Web 01" value={name} onChange={e=>setName(e.target.value)} required maxLength={64}/></Field>
            <Field label="分组"><TextInput placeholder="可选，选择或创建分组" value={group} onChange={e=>setGroup(e.target.value)} maxLength={40} list="group-list"/></Field>
            <datalist id="group-list">{groups.map(g=><option key={g} value={g}/>)}</datalist>
          </div>
          <div className="address-row">
            <Field label="IP 地址或域名"><TextInput spellCheck={false} autoComplete="off" placeholder="192.0.2.10" value={address} onChange={e=>setAddress(e.target.value)} required maxLength={253}/></Field>
            <Field label="SSH 端口"><TextInput type="number" min={1} max={65535} value={port} required onChange={e=>setPort(e.target.value)}/></Field>
          </div>
          <Field label="SSH 用户"><TextInput autoComplete="off" value={user} onChange={e=>setUser(e.target.value)} required maxLength={64}/></Field>
          <details className="more-fields">
            <summary><ChevronDown/>标签与备注</summary>
            <div className="form-stack">
              <Field label="标签"><TextInput value={tags} placeholder="使用逗号分隔，最多 12 个" onChange={e=>setTags(e.target.value)}/></Field>
              <Field label="备注"><TextInput value={note} maxLength={300} placeholder="可选，请勿填写密码等敏感信息" onChange={e=>setNote(e.target.value)}/></Field>
            </div>
          </details>
          {node && <>
            <div className="row"><span className="small">重新校验指纹并更换凭据</span><Toggle label="更换凭据" checked={needsAuth} disabled={changed} onChange={setReplace}/></div>
            <div className="row"><span className="small">暂停节点采集和所有 SSH 连接</span><Toggle label="暂停节点" checked={disabled} onChange={setDisabled}/></div>
            {changed&&<Notice>连接地址或用户已更改，需要重新输入凭据。</Notice>}
            {disabled&&!node.disabled&&<Notice tone="warning">保存后此节点的活动终端会立即断开。</Notice>}
          </>}
          {!node && <Notice>下一步仅读取服务器公钥指纹。确认身份后再输入 SSH 凭据。</Notice>}
        </>}
        {step===1 && probe && <>
          <div className="pin-card">
            <span className="inline"><Fingerprint/>{probe.type}</span>
            <strong>{connection(endpoint)}</strong>
            <div className="pin-value"><code>{probe.fingerprint}</code><CopyButton text={probe.fingerprint} label="复制指纹"/></div>
          </div>
          {changedKey&&<Notice tone="error">本次指纹与原记录不同。请先核实是否重装系统或轮换了 SSH 主机密钥。</Notice>}
          <div className="verify-help">
            <h3>通过独立渠道核对</h3>
            {checkCommand?<><p>从云控制台或已信任的终端登录目标服务器，核对同类型主机公钥的指纹。下方命令使用默认公钥路径。</p>
              <div className="pin-value"><code>{checkCommand}</code><CopyButton text={checkCommand} label="复制核验命令"/></div></>:
              <p>未识别此公钥类型的默认路径。请从可信控制台获取对应主机公钥的 SHA-256 指纹，逐字核对。</p>}
          </div>
          <Field label={changedKey?'粘贴可信渠道提供的新指纹':'自动比对指纹（可选）'} hint={changedKey?'主机指纹发生变化，必须独立核实新指纹。原指纹为 '+node.fingerprint:'支持 SHA256 指纹或 ssh-keygen -lf 的单行输出。'}>
            <TextInput autoComplete="off" autoCapitalize="off" spellCheck={false} value={known} maxLength={1024} onChange={e=>{setKnown(e.target.value);setVerified(false)}} placeholder="SHA256:…" className="mono"/>
          </Field>
          {!!known.trim()&&<Notice tone={pinMatch?'positive':'error'}>{pinMatch?'指纹完全一致，请确认来源可信。':'指纹不一致或格式错误，请暂停接入并核实。'}</Notice>}
          <label className="check-row"><input type="checkbox" disabled={!pinMatch&&(!!known.trim()||!!changedKey)} checked={verified} onChange={e=>setVerified(e.target.checked)}/>我已通过可信渠道核实指纹一致</label>
        </>}
        {step===2 && <>
          <div className="verified-summary"><ShieldCheck/><span>{connection(endpoint)}</span><small>已核对指纹</small></div>
          <Segments<'key'|'password'> label="认证方式" value={mode} onChange={value=>{if(value!==mode){clearCredentials();setMode(value)}}} options={[['key',<><KeyRound/>SSH 私钥</>],['password',<><LockKeyhole/>密码</>]]}/>
          {mode==='password'?<Field label="SSH 登录密码">
            <SecretInput autoFocus required autoComplete="new-password" value={password} placeholder="输入远程用户密码" onChange={e=>setPassword(e.target.value)}/>
          </Field>:<>
            <PrivateKeyInput change={setKey} locked={busy}/>
            <Field label="私钥口令（可选）"><SecretInput autoComplete="new-password" value={passphrase} placeholder="仅加密私钥需要" onChange={e=>setPassphrase(e.target.value)}/></Field>
          </>}
          <Notice>连接测试通过后，凭据将加密保存在平台主机上。已保存的凭据不支持回显。</Notice>
        </>}
        {error&&<Notice tone="error">{error}</Notice>}
      </fieldset>
      <Actions>
        {step>0?<Button icon={ArrowLeft} disabled={busy} onClick={back}>上一步</Button>:<Button disabled={busy} onClick={onClose}>取消</Button>}
        <Button type="submit" variant="primary" busy={busy} disabled={step===1&&!allowed||step===2&&mode==='key'&&!hasKey||step===0&&(!name.trim()||!user.trim()||!address.trim())}>
          {busy?(step===0&&needsAuth?'读取指纹…':'正在保存…'):!needsAuth?'保存修改':step===0?'获取指纹':step===1?'下一步':'测试连接并保存'}
          {!busy&&needsAuth&&step!==2&&<ArrowRight/>}
        </Button>
      </Actions>
    </form>
  </Modal>
}
