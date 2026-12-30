import { useState } from 'react'
import { FolderOpen, MousePointer2, SquareTerminal } from 'lucide-react'
import { connection } from '../format'
import type { Host } from '../model'
import { LiteralPath, Actions, Button, Field, Modal, Notice, TextInput } from '../ui'
import { safeDirectory, type DirectoryHints } from './directory'

export function JumpDirectory({node,hints,close,navigate}:{
  node:Host;hints:DirectoryHints;close:()=>void;navigate:(value:string)=>void
}){
  const [path,setPath]=useState(hints.selection||hints.reported||'')
  const valid=safeDirectory(path)
  return <Modal title="从终端定位目录" description={node.name+' · '+connection(node)} onClose={close}>
    <div className="form-stack">
      {hints.selection||hints.reported?<div className="jump-options">
        {hints.selection&&<button type="button" aria-pressed={path===hints.selection} onClick={()=>setPath(hints.selection!)}>
          <MousePointer2/><span>当前选区<code dir="ltr"><LiteralPath value={hints.selection}/></code></span>
        </button>}
        {hints.reported&&<button type="button" aria-pressed={path===hints.reported} onClick={()=>setPath(hints.reported!)}>
          <SquareTerminal/><span>终端上报的目录<code dir="ltr"><LiteralPath value={hints.reported}/></code></span>
        </button>}
      </div>:<Notice>未检测到可用目录。可以在终端选中绝对路径后重新打开，或直接输入。部分 shell 会通过 OSC 7 上报当前目录。</Notice>}
      <Field label="核对目录路径" hint={path&&!valid?'请使用规范的绝对路径，不能指向 /proc、/sys 或 /dev。':'仅在当前节点浏览此目录。远端程序可以显示不准确的路径，请确认后打开。'}>
        <TextInput autoFocus value={path} onChange={e=>setPath(e.target.value)} dir="ltr" spellCheck={false} autoCorrect="off" autoComplete="off" placeholder="/var/log" maxLength={4096}/>
      </Field>
    </div>
    <Actions>
      <Button onClick={close}>取消</Button>
      <Button icon={FolderOpen} variant="primary" disabled={!valid} onClick={()=>{if(valid){close();navigate(path)}}}>打开目录</Button>
    </Actions>
  </Modal>
}
