import { useEffect, useMemo, useRef, useState } from 'react'
import CodeMirror, { EditorState, EditorView, keymap, type Extension, type ReactCodeMirrorRef } from '@uiw/react-codemirror'
import { StreamLanguage } from '@codemirror/language'
import { openSearchPanel } from '@codemirror/search'
import { unifiedMergeView } from '@codemirror/merge'
import { json } from '@codemirror/lang-json'
import { yaml } from '@codemirror/lang-yaml'
import { python } from '@codemirror/lang-python'
import { javascript } from '@codemirror/lang-javascript'
import { nginx } from '@codemirror/legacy-modes/mode/nginx'
import { properties } from '@codemirror/legacy-modes/mode/properties'
import { shell } from '@codemirror/legacy-modes/mode/shell'
import { oneDark } from '@codemirror/theme-one-dark'
import { FileDiff, FilePlus2, Save, Search, WrapText } from 'lucide-react'
import { toast } from 'sonner'
import { message, nodePost } from '../../api'
import { bytes, join, platformKey } from '../../format'
import { Actions, Button, IconButton, Modal, Notice, TextInput, useConfirm } from '../../ui'
import { Result, useRemote, type Target } from '../shared'
import { maxEdit, protectedPath, validName, type Entry, type TextFile } from './model'

function language(name:string):[string,Extension]{
  const path=name.toLowerCase()
  if(path.endsWith('.json'))return ['JSON',json()]
  if(/\.ya?ml$/.test(path))return ['YAML',yaml()]
  if(/\.(mjs|cjs|js|ts|jsx|tsx)$/.test(path))return ['JS / TS',javascript({typescript:true,jsx:true})]
  if(path.endsWith('.py'))return ['Python',python()]
  if(/\.(sh|bash|bashrc|zsh|zshrc|profile)$/.test(path))return ['Shell',StreamLanguage.define(shell)]
  if(path.includes('nginx'))return ['Nginx',StreamLanguage.define(nginx)]
  if(/\.(conf|service|env|ini|properties|cfg|timer|socket)$/.test(path))return ['配置文件',StreamLanguage.define(properties)]
  return ['纯文本',[]]
}

const editorTheme=EditorView.theme({
  '&':{fontSize:'13px',backgroundColor:'var(--input)'},
  '.cm-scroller':{fontFamily:'var(--mono)',lineHeight:'1.75',fontVariantLigatures:'none'},
  '.cm-gutters':{backgroundColor:'var(--input)',color:'var(--subtle)',borderRight:'1px solid var(--hairline)'},
  '.cm-content':{paddingBlock:'12px'},
  '.cm-activeLine':{backgroundColor:'var(--hover)'},'.cm-activeLineGutter':{backgroundColor:'var(--hover)'},
  '.cm-line':{paddingLeft:'14px'},
})
const phrases=EditorState.phrases.of({
  'Find':'查找','Replace':'替换','next':'下一个','previous':'上一个','all':'全部','match case':'区分大小写',
  'by word':'全字匹配','regexp':'正则表达式','replace':'替换','replace all':'全部替换','close':'关闭',
  'Go to line':'转到行','go':'跳转','Search':'搜索','Replace all':'全部替换',
})
const setup={autocompletion:false,highlightActiveLineGutter:true,allowMultipleSelections:true,closeBrackets:false}
type Props=Target&{path:string;close:()=>void;saved:()=>void}

function Document({node,path,close,saved,file}:Props&{file?:TextFile}){
  const confirm=useConfirm()
  const ref=useRef<ReactCodeMirrorRef>(null)
  const [name,setName]=useState(file?.name||'')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [diff,setDiff]=useState(false)
  const [wrap,setWrap]=useState(false)
  const original=file?.content||''
  const crlf=original.includes('\r\n')
  const mixed=/\r(?!\n)/.test(original)||crlf&&/(^|[^\r])\n/.test(original)
  const text=useMemo(()=>original.replace(/\r\n?/g,'\n'),[original])
  const [value,setValue]=useState(text)
  const dirty=value!==text||!file&&!!name
  const output=useMemo(()=>crlf?value.replaceAll('\n','\r\n'):value,[crlf,value])
  const size=useMemo(()=>new TextEncoder().encode(output).byteLength,[output])
  const target=file?.path||join(path,name)
  const invalid=size>maxEdit||mixed||!validName(name)||protectedPath(target)||!dirty||busy
  const [syntax,mode]=useMemo(()=>language(target),[target])
  const saveButton=useRef<HTMLButtonElement>(null)
  const extensions=useMemo(()=>[
    mode,editorTheme,phrases,EditorState.tabSize.of(4),
    EditorView.contentAttributes.of({'aria-label':'文件内容',autocapitalize:'off',spellcheck:'false'}),
    keymap.of([{key:'Mod-s',run:()=>{saveButton.current?.click();return true}}]),
    wrap?EditorView.lineWrapping:[],
    diff?unifiedMergeView({original:text,mergeControls:false,diffConfig:{scanLimit:350},deletedChunkMaxLines:500}):[],
  ],[mode,text,diff,wrap])
  useEffect(()=>{
    if(!dirty)return
    function warn(e:BeforeUnloadEvent){e.preventDefault();e.returnValue=true}
    window.addEventListener('beforeunload',warn)
    return ()=>window.removeEventListener('beforeunload',warn)
  },[dirty])
  async function attemptClose(){
    if(!busy&&(!dirty||await confirm({title:'放弃未保存的更改？',description:<span className="mono">{target}</span>,confirm:'放弃更改',danger:true})))close()
  }
  async function save(){
    if(invalid)return
    if(file&&!await confirm({title:'保存远程文件？',description:<>
      即将更新 <strong>{node.name}</strong> 上的文件。
      <p className="target-command mono">{target}</p>
      将校验原内容并原子替换。所有者和普通权限会保留，扩展属性、ACL 和硬链接关系可能变化。
    </>,confirm:'写入文件'}))return
    setBusy(true);setError('')
    try{
      await nodePost(node,'files',{action:file?'edit':'create',path:target,version:file?.version,digest:file?.digest,content:output})
      toast.success(file?'已保存 '+name:'已创建 '+name)
      saved()
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title={file?'编辑文件':'新建文件'} description={node.name+' · '+(file?.path||path)} className="editor-modal" locked={busy} onClose={attemptClose}>
    <div className="editor-actions">
      {!file?<TextInput placeholder="文件名" icon={FilePlus2} autoFocus value={name} onChange={e=>setName(e.target.value)} aria-label="文件名" autoComplete="off"/>:
        <span className="small muted mono truncate">{file.permissions} · UID {file.uid} · GID {file.gid}</span>}
      <div className="grow"/>
      <IconButton label="查找与替换" icon={Search} onClick={()=>{if(ref.current?.view)openSearchPanel(ref.current.view)}}/>
      <IconButton label="自动换行" icon={WrapText} aria-pressed={wrap} onClick={()=>setWrap(v=>!v)}/>
      {!!file&&<Button size="sm" icon={FileDiff} variant={diff?'soft':'default'} aria-pressed={diff} onClick={()=>setDiff(v=>!v)}>对比更改</Button>}
    </div>
    <div className="editor-wrap">
      <CodeMirror ref={ref} value={value} onChange={setValue} height="100%" basicSetup={setup} extensions={extensions}
        readOnly={busy||mixed} theme={document.documentElement.dataset.theme==='light'?'light':oneDark}/>
    </div>
    <div className="editor-foot">
      <span>{syntax}</span><span>{crlf?'CRLF':'LF'}</span><span>{bytes(size)}</span>
      <span className="grow"/><span>{dirty?'尚未保存':file?'内容未更改':'新文件权限 0600'}</span>
    </div>
    {size>maxEdit&&<Notice tone="error">文件超过 1 MiB，无法在线保存。</Notice>}
    {mixed&&<Notice tone="warning">检测到混合或旧式换行符，已切换为只读以保护原始文件。</Notice>}
    {error&&<Notice tone="error">{error}</Notice>}
    <Actions>
      <span className="muted small hide-mobile">{platformKey} + S</span>
      <Button disabled={busy} onClick={attemptClose}>关闭</Button>
      <Button ref={saveButton} icon={Save} variant="primary" disabled={invalid} busy={busy} onClick={save}>{file?'保存修改':'创建文件'}</Button>
    </Actions>
  </Modal>
}

function RemoteDocument({entry,...props}:Props&{entry:Entry}){
  const query=useRemote<TextFile>(props.node,'files/text?'+new URLSearchParams({path:entry.path,version:entry.version}))
  if(query.isSuccess)return <Document {...props} file={query.data}/>
  return <Modal title="打开文件" description={entry.path} onClose={props.close}>
    <Result query={query}>{()=>null}</Result>
  </Modal>
}
export default function Editor({entry,...props}:Props&{entry?:Entry}){
  return entry?<RemoteDocument {...props} entry={entry}/>:<Document {...props}/>
}

