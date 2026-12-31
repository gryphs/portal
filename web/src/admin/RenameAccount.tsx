import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { message, put } from '../api'
import { accountNamePattern, type Member } from '../model'
import { Actions, Button, Field, Modal, Notice, TextInput } from '../ui'
import { useWorkspace } from '../workspace'

export function RenameAccount({account,close,saved}:{account:Member;close:()=>void;saved?:()=>void}){
  const {me,signedOut}=useWorkspace()
  const [input,setInput]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const self=account.id===me.profile.id
  const name=input.trim()
  const valid=accountNamePattern.test(name)&&name!==account.name

  async function submit(e:FormEvent){
    e.preventDefault()
    if(busy||!valid)return
    setBusy(true)
    setError('')
    try{
      await put(self?'account/name':'members/'+account.id+'/name',{name,revision:account.revision})
      if(self){
        signedOut()
        toast.success('账号已改为 '+name+'，请使用新账号登录')
      }else{
        close()
        saved?.()
        toast.success('账号已改为 '+name)
      }
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }

  return <Modal title="修改账号名" description={`正在修改 ${account.name} 的登录账号名。保存后，该账号的所有登录会话将注销，关联的 SSH 终端和文件传输将中断。`} onClose={close} locked={busy}>
    <form onSubmit={submit}>
      <div className="form-stack">
        <Field label="新账号名" hint="2–40 个字符，以小写字母开头，可使用小写字母、数字、点、横线和下划线。">
          <TextInput autoFocus required autoComplete="off" autoCapitalize="off" spellCheck={false} maxLength={40}
            value={input} readOnly={busy} onChange={e=>{setInput(e.target.value.toLowerCase());setError('')}}/>
        </Field>
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions>
        <Button onClick={close} disabled={busy}>取消</Button>
        <Button type="submit" variant="primary" busy={busy} disabled={!valid}>{self?'保存并重新登录':'保存新账号名'}</Button>
      </Actions>
    </form>
  </Modal>
}
