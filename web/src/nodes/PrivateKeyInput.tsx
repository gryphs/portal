import { useEffect, useRef, useState } from 'react'
import { FileKey2, KeyRound, Upload, X } from 'lucide-react'
import { Field, IconButton, Notice, TextInput } from '../ui'

const maxSize=65536
type Props={change:(value:string)=>void;locked:boolean}

// Import in one operation. Never render pasted file contents in a textarea,
// file name, validation message or DOM attribute. Server-side parsing and
// the pinned SSH handshake remain authoritative.
export function PrivateKeyInput({change,locked}:Props){
  const [kind,setKind]=useState('')
  const [error,setError]=useState('')
  const [reading,setReading]=useState(false)
  const generation=useRef(0)
  useEffect(()=>()=>{generation.current++},[])
  function clear(){
    generation.current++
    setKind('');setError('');setReading(false);change('')
  }
  function importText(text:string){
    clear()
    if(text.length>maxSize||new TextEncoder().encode(text).length>maxSize){setError('私钥文件不能超过 64 KiB');return}
    const raw=text.trim()
    const match=/^-----BEGIN ((?:OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY)-----\r?\n/.exec(raw)
    if(!match||!raw.endsWith('-----END '+match[1]+'-----')||raw.indexOf('-----BEGIN ',1)>=0||raw.includes('\x00')){
      setError('请导入单个完整的 OpenSSH 或 PEM 私钥，包含起始和结束行。请勿使用 .pub 公钥。')
      return
    }
    change(raw+'\n')
    setKind(match[1]==='OPENSSH PRIVATE KEY'?'OpenSSH':'PEM')
  }
  async function importFile(file?:File){
    if(!file||locked)return
    clear()
    if(file.size>maxSize){setError('私钥文件不能超过 64 KiB');return}
    const token=generation.current
    setReading(true)
    try{
      const data=await file.text()
      if(token===generation.current)importText(data)
    }catch{
      if(token===generation.current){setError('无法读取文件');setReading(false)}
    }
  }
  return <div className="key-entry" onDragOver={e=>e.preventDefault()} onDrop={e=>{
    e.preventDefault()
    if(locked)return
    if(e.dataTransfer.files.length!==1){clear();setError('请拖入单个私钥文件');return}
    void importFile(e.dataTransfer.files[0])
  }}>
    {kind?<div className="key-ready" role="status">
      <FileKey2/><div className="grow"><b>已载入 {kind} 私钥</b><span>内容已隐藏，保存时验证密钥与口令。</span></div>
      <IconButton icon={X} label="清除私钥" onClick={clear}/>
    </div>:<>
      <Field label="SSH 私钥">
        <TextInput autoComplete="off" autoCapitalize="off" autoCorrect="off" spellCheck={false} icon={KeyRound}
          value="" onChange={()=>{}} onBeforeInput={e=>e.preventDefault()} aria-label="粘贴 SSH 私钥"
          onPaste={e=>{e.preventDefault();if(!locked)importText(e.clipboardData.getData('text/plain'))}}
          placeholder={reading?'正在读取…':'在此粘贴私钥，或拖入私钥文件'}/>
      </Field>
      <label className="key-import inline">
        <Upload/>从本机选择私钥
        <input type="file" aria-label="选择私钥" onChange={e=>{
          const file=e.target.files?.[0]
          e.target.value=''
          void importFile(file)
        }}/>
      </label>
    </>}
    {error&&<Notice tone="error">{error}</Notice>}
  </div>
}
