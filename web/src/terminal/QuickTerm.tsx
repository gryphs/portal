import { useEffect, useRef, useState } from 'react'
import { Command } from 'cmdk'
import { ArrowDown, ArrowUp, BellRing, CaseSensitive, CornerDownLeft, KeyboardOff, LoaderCircle, RefreshCw, Search, X } from 'lucide-react'
import type { TabNode } from 'react-resizable-panels'
import type { Terminal } from '@xterm/xterm'
import { connection } from '../format'
import { IconButton, Modal, Segments } from '../ui'
import type { Phase, Target } from './engine'
import { scan, type Hit } from './scrollback'
import './quickterm.css'

export type QuickMode='tabs'|'output'
interface Props{
  tabs:TabNode<Target>[]
  current:string
  phases:Record<string,Phase>
  flags:Record<string,{locked?:boolean;activity?:string}>
  sources:(ids:string[])=>{terminal:Terminal;id:string}[]
  initial:QuickMode
  choose:(id:string,reveal?:()=>boolean)=>void
  close:()=>void
}

const clean=(s:string)=>s.replace(/\p{Bidi_Control}/gu,'�')
export function QuickTerm({tabs,current,phases,flags,initial,choose,close,sources}:Props){
  const [mode,setMode]=useState<QuickMode>(initial)
  const [input,setInput]=useState('')
  const [sensitive,setSensitive]=useState(false)
  const [searching,setSearching]=useState(false)
  const [hits,setHits]=useState<Hit[]>([])
  const [retry,setRetry]=useState(0)
  const field=useRef<HTMLInputElement>(null)
  const output=mode==='output'
  const ids=tabs.map(t=>t.id).join(',')
  const query=input.trim()
  const matching=tabs.filter(t=>[t.title,t.data.name,connection(t.data)].join(' ').toLowerCase().includes(query.toLowerCase()))
  useEffect(()=>{
    setHits([])
    if(!output||!query){setSearching(false);return}
    const controller=new AbortController()
    setSearching(true)
    const start=window.setTimeout(()=>{
      scan(sources(ids.split(',')),query,sensitive,controller.signal,(found,done)=>{
        if(controller.signal.aborted)return
        setHits(found)
        setSearching(!done)
      })
    },140)
    return ()=>{clearTimeout(start);controller.abort()}
  },[ids,sources,output,query,sensitive,retry])
  const focus=()=>field.current?.focus()
  const change=(next:QuickMode)=>{setMode(next);setInput('');focus()}
  const text=output?'在所有终端中查找输出':'按标签、主机名或地址切换'
  return <Modal title="快速切换与查找" className="quick-term" onClose={close}>
    <div className="quick-mode">
      <Segments<QuickMode> label="查找范围" options={[['tabs','终端标签 · '+tabs.length],['output','全部输出']]} value={mode} onChange={change}/>
      <div className="grow"/>
      <IconButton label="关闭" icon={X} size="sm" onClick={close}/>
    </div>
    <Command loop label={text} shouldFilter={false}>
      <div className="command-input">
        <Search/>
        <Command.Input ref={field} autoFocus placeholder={text} value={input} onValueChange={setInput} maxLength={128}
          autoComplete="off" autoCapitalize="none" spellCheck={false} onKeyDown={e=>{
            if(e.ctrlKey&&e.key==='/'){e.preventDefault();change(output?'tabs':'output')}
          }}/>
        {output&&<>
          <IconButton label="区分大小写" size="sm" icon={CaseSensitive} aria-pressed={sensitive} onClick={()=>{setSensitive(!sensitive);focus()}}/>
          <IconButton label="重新查找" size="sm" disabled={!query} icon={RefreshCw} onClick={()=>{setRetry(v=>v+1);focus()}}/>
        </>}
      </div>
      <Command.List>
        {!output&&matching.map(tab=>{
          const i=tabs.indexOf(tab)
          const status=flags[tab.id]
          return <Command.Item key={tab.id} value={tab.id} onSelect={()=>choose(tab.id)}>
            <span className={'dot phase-'+(phases[tab.id]||'connecting')}/>
            <div className="grow min-zero">
              <strong className="truncate">{tab.title}</strong>
              <span className="mono truncate">{tab.data.name} · {connection(tab.data)}</span>
            </div>
            {status?.locked&&<KeyboardOff aria-label="输入已锁定"/>}
            {status?.activity==='bell'?<BellRing aria-label="终端响铃"/>:status?.activity&&<small>新输出</small>}
            {tab.id===current&&<small>当前</small>}
            {i<9&&<kbd>Alt {i+1}</kbd>}
          </Command.Item>
        })}
        {output&&hits.map(hit=>{
          const tab=tabs.find(t=>t.id===hit.id)
          return tab?<Command.Item key={hit.id+':'+hit.row} value={hit.id+':'+hit.row} onSelect={()=>choose(hit.id,hit.pin())}>
            <div className="grow min-zero">
              <div className="quick-caption">
                <span className={'dot phase-'+(phases[tab.id]||'connecting')}/>
                <strong className="truncate">{tab.title}</strong>
                <span className="mono truncate">{connection(tab.data)}</span>
              </div>
              <code className="quick-preview" dir="ltr">{clean(hit.left)}<mark>{clean(hit.match)}</mark>{clean(hit.right)}</code>
            </div>
          </Command.Item>:null
        })}
        {output&&searching&&<div className="quick-pending" role="status"><LoaderCircle className="spin"/>正在查找…</div>}
        {(!output||!searching)&&<Command.Empty>{output?query?'未找到匹配输出，可刷新查找最新内容':'仅查找本页已打开终端的本地回滚记录':'没有匹配的终端标签'}</Command.Empty>}
      </Command.List>
      <div className="command-foot">
        <span>{output?'本机查找 · 每个终端最多 8 行':'切换到现有连接'}</span>
        <div className="grow"/><ArrowUp/><ArrowDown/>选择<CornerDownLeft/>定位
      </div>
    </Command>
  </Modal>
}
