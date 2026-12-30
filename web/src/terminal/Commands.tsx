import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ArrowLeft, ArrowRightToLine, ChevronRight, CopyPlus, FileCode2, Pencil, Plus, Save, SquareTerminal, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api, post, put, remove, message } from '../api'
import { Actions, Button, Empty, ErrorState, Field, IconButton, Loading, Modal, Notice, SearchBox, Segments, Select, TextInput, useConfirm } from '../ui'
import { connection } from '../format'
import { type Target } from './engine'
import { standard, validCommand, type Command } from './commandText'
import './commands.css'

interface Props {target:Target;close:()=>void;fill:(value:string)=>void}
const blank:Command={id:'',name:'',text:'',group:'',revision:0}
export function Commands({target,close,fill}:Props) {
  const confirm=useConfirm()
  const [mode,setMode]=useState<'standard'|'mine'>('standard')
  const [q,setQ]=useState('')
  const [group,setGroup]=useState('')
  const [draft,setDraft]=useState<Command|null>(null)
  const [preview,setPreview]=useState<Command|null>(null)
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const library=useQuery({queryKey:['snippets'],queryFn:({signal})=>api<Command[]>('snippets',{signal}),
    enabled:mode==='mine',staleTime:0,gcTime:0})
  const list=mode==='standard'?standard:library.data||[]
  const groups=Array.from(new Set(list.map(item=>item.group).filter(Boolean)))
  const shown=list.filter(item=>(!group||item.group===group)&&[item.name,item.text,item.group].some(v=>v.toLowerCase().includes(q.trim().toLowerCase())))
  function changeMode(tab:typeof mode){
    setMode(tab);setQ('');setGroup('')
  }
  function edit(cmd:Command){
    setDraft(cmd)
    setPreview(null);setError('')
  }
  function back(){
    setDraft(null);setPreview(null);setError('')
  }
  async function save(){
    if(!draft||busy)return
    const {id,name,text,group,revision}=draft
    const body={name,text,group,revision}
    setBusy(true);setError('')
    try{
      if(id)await put('snippets/'+id,body)
      else await post('snippets',body)
      if(mode==='mine')await library.refetch()
      changeMode('mine')
      back()
      toast.success(id?'已更新个人命令':'已保存到个人命令库')
    }catch(e){setError(message(e))}
    finally{setBusy(false)}
  }
  async function drop(cmd:Command){
    if(busy||!cmd.id||!await confirm({title:'删除这条个人命令？',description:<>即将从你的命令库中删除「{cmd.name}」。</>,danger:true,confirm:'删除'}))return
    setBusy(true)
    try{
      await remove('snippets/'+cmd.id,{revision:cmd.revision})
      await library.refetch();setGroup('')
      toast.success('已移除命令')
    }catch(e){toast.error(message(e))}
    finally{setBusy(false)}
  }
  const editing=draft||preview
  const valid=!!editing&&validCommand(editing.text)
  const title=draft?(draft.id?'编辑个人命令':'新建个人命令'):preview?'填入终端':'常用命令'
  return <Modal title={title} className="command-library" locked={busy} wide onClose={close}
      description={<><span>{target.name}</span> · <span className="mono">{connection(target)}</span></>}>
    {editing?<div className="form-stack">
      {draft?<div className="form-columns">
        <Field label="名称"><TextInput autoFocus autoComplete="off" maxLength={40} placeholder="例如，检查内存" value={draft.name} onChange={e=>setDraft({...draft,name:e.target.value})}/></Field>
        <Field label="分组（可选）"><TextInput autoComplete="off" placeholder="输入或选择分组" value={draft.group} list="command-groups" maxLength={24} onChange={e=>setDraft({...draft,group:e.target.value})}/>
          <datalist id="command-groups">{Array.from(new Set(library.data?.map(x=>x.group).filter(Boolean))).map(value=><option key={value} value={value}/>)}</datalist>
        </Field>
      </div>:<strong className="command-name">{preview?.name}</strong>}
      <Field label={draft?'单行命令':'检查待填入的内容，可临时修改'} hint={editing.text&&!valid?'仅支持可见的单行文本，最多 1024 字符。':draft?'命令仅本人可用，保存在平台加密数据库。请勿写入口令、密钥或令牌。':'只向当前窗格填入文本，不附带回车。请确保远端正在等待命令。'}>
        <textarea className="text-area mono" dir="ltr" spellCheck={false} autoCorrect="off" autoCapitalize="off" autoComplete="off"
          value={editing.text} maxLength={2048} aria-label="命令内容" aria-invalid={!valid&&!!editing.text}
          placeholder="free -h" onChange={e=>{const next={...editing,text:e.target.value}; if(draft)setDraft(next);else setPreview(next)}}/>
      </Field>
      {error&&<Notice tone="error">{error}</Notice>}
      <Actions>
        <Button onClick={back} disabled={busy} icon={ArrowLeft} variant="ghost">返回</Button>
        <div className="grow"/>
        {draft?<Button variant="primary" icon={Save} busy={busy} onClick={save} disabled={!valid||!draft.name.trim()}>保存命令</Button>:
          <Button variant="primary" icon={ArrowRightToLine} disabled={!valid} onClick={()=>fill(editing.text)}>填入终端</Button>}
      </Actions>
    </div>:<>
      <div className="commands-top">
        <Segments<typeof mode> label="命令来源" options={[['standard','内置'],['mine','个人']]} value={mode} onChange={changeMode}/>
        <Button size="sm" icon={Plus} onClick={()=>edit({...blank,group:mode==='mine'?group:''})} disabled={busy}>新建命令</Button>
      </div>
      <div className="commands-filter">
        <SearchBox placeholder="搜索名称或命令" value={q} onChange={setQ}/>
        <Select label="命令分组" choices={[['','全部分组'],...groups.map((v):[string,string]=>[v,v])]} value={group} onChange={setGroup}/>
      </div>
      <div className="commands-list">
        {mode==='mine'&&library.isLoading?<Loading/>:mode==='mine'&&library.isError?<ErrorState error={library.error} retry={()=>library.refetch()}/>:!shown.length?
          <Empty icon={FileCode2} title={!list.length?'暂无个人命令':'没有匹配的命令'} note={!list.length?'新建自己的命令，或从内置列表中复制。':'调整搜索内容或分组。'}/>:
          shown.map(cmd=><div className="command-item" key={cmd.id||cmd.name}>
            <button type="button" className="command-view" aria-label={'预览 '+cmd.name} onClick={()=>setPreview(cmd)} disabled={busy}>
              <SquareTerminal/>
              <span className="min-zero"><span className="command-caption"><b className="truncate">{cmd.name}</b>{cmd.group&&<small className="truncate">{cmd.group}</small>}</span>
                <code className="truncate" dir="ltr">{cmd.text}</code></span>
              <ChevronRight/>
            </button>
            {cmd.id?<><IconButton icon={Pencil} label={'编辑 '+cmd.name} onClick={()=>edit(cmd)} disabled={busy} size="sm"/>
              <IconButton label={'删除 '+cmd.name} icon={Trash2} onClick={()=>drop(cmd)} disabled={busy} size="sm"/></>:
              <IconButton icon={CopyPlus} label={'另存为个人命令 · '+cmd.name} size="sm" onClick={()=>edit(cmd)}/>}
          </div>)}
      </div>
      <div className="commands-foot"><span>{mode==='mine'?'选择命令后可预览和修改':'内置查询 · 仅填入，不附带回车'}</span><span>{mode==='mine'?list.length+' / 64':shown.length+' 条命令'}</span></div>
    </>}
  </Modal>
}
