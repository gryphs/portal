import { useWrite } from '../WriteApproval'
import { useState } from 'react'
import { toast } from 'sonner'
import { LiteralPath, Actions, Button, Field, Modal, Notice, TextInput } from '../../ui'
import { message } from '../../api'
import { dirname, join } from '../../format'
import type { Target } from '../shared'
import { type Action, type Entry, protectedPath, validName, validPath } from './model'

function Permissions({mode,onChange}:{mode:string;onChange:(mode:string)=>void}){
  const valid=/^[0-7]{3}$/.test(mode)
  function flip(i:number,mask:number){
    const digits=(valid?mode:'000').split('')
    digits[i]=String(Number(digits[i])^mask)
    onChange(digits.join(''))
  }
  return <>
    <table className="permissions-grid">
      <thead><tr><th>访问主体</th><th>读 r</th><th>写 w</th><th>执行 x</th></tr></thead>
      <tbody>{['所有者','用户组','其他用户'].map((name,i)=><tr key={name}>
        <th>{name}</th>
        {[4,2,1].map((mask,j)=><td key={mask}><input type="checkbox" checked={valid&&!!(Number(mode[i])&mask)} onChange={()=>flip(i,mask)} aria-label={name+['读','写','执行'][j]}/></td>)}
      </tr>)}</tbody>
    </table>
    <Field label="八进制权限"><TextInput value={mode} inputMode="numeric" pattern="[0-7]{3}" required maxLength={3} onChange={e=>onChange(e.target.value)}/></Field>
    {valid&&!!(Number(mode[2])&2)&&<Notice tone="warning">其他用户可以写入此路径。请检查是否确有需要。</Notice>}
  </>
}
type Props=Target&{path:string;entry?:Entry;action:Action;close:()=>void;saved:()=>void}
const titles:Record<Action,string>={mkdir:'新建目录',rename:'重命名或移动',chmod:'修改权限'}
export function ActionDialog({node,path,entry,action,close,saved}:Props) {
  const [name,setName]=useState(entry?.name||'')
  const [targetDir,setTargetDir]=useState(entry?dirname(entry.path):path)
  const [mode,setMode]=useState(entry?.mode||'600')
  const write=useWrite()
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const target=join(targetDir,name)
  const valid=action==='chmod'?!entry?.specialMode&&/^[0-7]{3}$/.test(mode)&&mode!==entry?.mode:
    validName(name)&&validPath(targetDir)&&validPath(target)&&target!==entry?.path&&!protectedPath(target)
  async function submit(){
    if(!valid||busy)return
    setBusy(true);setError('')
    try{
      if(!await write(node,'files',{action,path:entry?.path||target,version:entry?.version,
        target:action==='rename'?target:undefined,mode:action==='chmod'?mode:undefined}))return
      toast.success(action==='mkdir'?'目录已创建':action==='rename'?'路径已更新':'权限已更新')
      saved()
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title={titles[action]} description={<>{node.name} · <LiteralPath value={entry?.path||path}/></>} onClose={close} locked={busy}>
    <form onSubmit={e=>{e.preventDefault();void submit()}}>
      <div className="form-stack">
        {action==='chmod'?<>
          <Permissions mode={mode} onChange={setMode}/>
          {entry?.kind==='dir'&&<Notice>仅修改此目录。缺少执行权限可能导致无法进入目录。</Notice>}
        </>:<>
          <Field label={action==='mkdir'?'目录名称':'名称'} hint={action==='mkdir'?'使用 0700 权限创建，仅所有者可访问。':undefined}>
            <TextInput autoFocus required autoComplete="off" spellCheck={false} value={name} onChange={e=>setName(e.target.value)} onFocus={e=>e.target.select()}/>
          </Field>
          {action==='rename'&&<Field label="目标目录" hint="请输入已存在的绝对路径。不会覆盖已有文件。">
            <TextInput required spellCheck={false} autoComplete="off" value={targetDir} onChange={e=>setTargetDir(e.target.value)}/>
          </Field>}
          {name&&!valid&&target!==entry?.path&&<Notice tone="warning">请检查名称和路径，避免特殊字符或受保护的目录。</Notice>}
        </>}
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions><Button disabled={busy} onClick={close}>取消</Button>
        <Button type="submit" variant="primary" busy={busy} disabled={!valid}>{action==='mkdir'?'创建目录':'保存修改'}</Button>
      </Actions>
    </form>
  </Modal>
}

