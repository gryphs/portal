import { useEffect, useState } from 'react'
import { StreamLanguage } from '@codemirror/language'
import type { Extension } from '@codemirror/state'
import { toast } from 'sonner'

const modes:Record<string,()=>Promise<Extension>>={
  '纯文本':async()=>[],
  'Shell':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/shell')).shell),
  'Nginx':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/nginx')).nginx),
  '配置文件':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/properties')).properties),
  'TOML':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/toml')).toml),
  'Dockerfile':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/dockerfile')).dockerFile),
  'JSON':async()=>(await import('@codemirror/lang-json')).json(),
  'YAML':async()=>(await import('@codemirror/lang-yaml')).yaml(),
  'Python':async()=>(await import('@codemirror/lang-python')).python(),
  'JS / TS':async()=>(await import('@codemirror/lang-javascript')).javascript({typescript:true,jsx:true}),
  'Go':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/go')).go),
  'SQL':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/sql')).standardSQL),
  'Ruby':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/ruby')).ruby),
  'XML':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/xml')).xml),
  'HTML':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/xml')).html),
  'CSS':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/css')).css),
  'Diff':async()=>StreamLanguage.define((await import('@codemirror/legacy-modes/mode/diff')).diff),
}
const choices=Object.keys(modes).map((id):[string,string]=>[id,id])

function detect(target:string){
  const path=target.toLowerCase(),name=path.split('/').at(-1)||''
  if(/^(dockerfile|containerfile)(\.|$)/.test(name))return 'Dockerfile'
  if(/\.json$/.test(name))return 'JSON'
  if(/\.ya?ml$/.test(name))return 'YAML'
  if(/\.toml$/.test(name))return 'TOML'
  if(/\.(mjs|cjs|js|ts|jsx|tsx)$/.test(name))return 'JS / TS'
  if(name.endsWith('.py'))return 'Python'
  if(name.endsWith('.go'))return 'Go'
  if(name.endsWith('.sql'))return 'SQL'
  if(name.endsWith('.rb'))return 'Ruby'
  if(/\.(xml|svg)$/.test(name))return 'XML'
  if(/\.html?$/.test(name))return 'HTML'
  if(name.endsWith('.css'))return 'CSS'
  if(/\.(patch|diff)$/.test(name))return 'Diff'
  if(/\.(sh|bash|bashrc|bash_profile|zsh|zshrc|profile)$/.test(name)||path.startsWith('/etc/init.d/'))return 'Shell'
  if(path.includes('/nginx/')||name==='nginx.conf')return 'Nginx'
  if(/\.(conf|service|env|ini|properties|cfg|timer|socket|target|mount|network|path)$/.test(name)||/^(sshd?_config|\.env\..+)$/.test(name))return '配置文件'
  return '纯文本'
}

// Lazy grammar changes never remount the document. Slow responses from a
// previously selected language must not take over a renamed file.
export function useSyntax(target:string){
  const [picked,choose]=useState('')
  const auto=detect(target),language=picked||auto
  const [mode,setMode]=useState<Extension>([])
  useEffect(()=>{
    let live=true
    void modes[language]().then(value=>{if(live)setMode(value)},()=>{
      if(!live)return
      setMode([])
      toast.warning('未能加载语法高亮，已使用纯文本模式')
    })
    return ()=>{live=false}
  },[language])
  return {mode,picked,choose,options:[['','自动 · '+auto] as [string,string],...choices]}
}
