import { useEffect, useState } from 'react'
import { ArrowDown, ArrowLeft, ArrowRight, ArrowUp, ChevronDown, ChevronUp } from 'lucide-react'
import { cx } from '../format'

type KeypadProps={
  control:boolean
  expanded:boolean
  setExpanded:(v:boolean)=>void
  setControl:(v:boolean)=>void
  focus:()=>void
  send:(data:string)=>void
  application:()=>boolean
}

const pages=['导航','功能键','组合键'] as const
const cursorKeys=[['D','向左',ArrowLeft],['B','向下',ArrowDown],['A','向上',ArrowUp],['C','向右',ArrowRight]] as const
const fkeys=['OP','OQ','OR','OS','[15~','[17~','[18~','[19~','[20~','[21~','[23~','[24~']
const ctrl=['A','E','R','L','U','W','K','B','F','C','Z','D']

export function Keypad({control,setControl,expanded,setExpanded,focus,send,application}:KeypadProps){
  const [page,setPage]=useState<typeof pages[number]>('导航')
  useEffect(()=>{
    const media=window.matchMedia('(max-width:620px), (pointer:coarse)')
    const clear=()=>setControl(false)
    media.addEventListener('change',clear)
    return ()=>media.removeEventListener('change',clear)
  },[setControl])
  function cursor(letter:string) {
    return '\x1b'+(application()?'O':'[')+letter
  }
  function press(data:string){
    setControl(false)
    send(data)
  }
  const navKeys=[
    ['Home',()=>cursor('H')],['End',()=>cursor('F')],['PgUp',()=>'\x1b[5~'],['PgDn',()=>'\x1b[6~'],
    ['Insert',()=>'\x1b[2~'],['Del',()=>'\x1b[3~'],['⇧ Tab',()=>'\x1b[Z'],['退格',()=>'\x7f'],
  ] as const
  const keys=page==='导航'?navKeys:page==='功能键'?
    fkeys.map((code,i)=>['F'+(i+1),()=>'\x1b'+code] as const):
    ctrl.map(letter=>['Ctrl '+letter,()=>String.fromCharCode(letter.charCodeAt(0)-64)] as const)
  return <div className={cx('term-keybar',expanded&&'expanded')} onMouseDown={e=>e.preventDefault()} role="group" aria-label="终端辅助键">
    {expanded&&<div className="term-morekeys">
      <div>{pages.map(name=><button type="button" key={name} aria-pressed={name===page}
        onClick={()=>{setPage(name);setControl(false);focus()}}>{name}</button>)}</div>
      <div>{keys.map(([label,seq])=><button key={label} type="button" onClick={()=>press(seq())}>{label}</button>)}</div>
    </div>}
    <div className="term-basic-keys">
      <button type="button" onClick={()=>press('\x1b')}>Esc</button>
      <button type="button" onClick={()=>press('\t')}>Tab</button>
      <button type="button" aria-pressed={control} onClick={()=>{setControl(!control);focus()}}>Ctrl</button>
      <button type="button" aria-label="发送 Ctrl C" onClick={()=>press('\x03')}>^C</button>
      {cursorKeys.map(([letter,name,Icon])=><button key={letter} type="button" aria-label={name}
        onClick={()=>press(control?'\x1b[1;5'+letter:cursor(letter))}><Icon/></button>)}
      <button type="button" aria-expanded={expanded} aria-label={expanded?'收起辅助键':'更多辅助键'}
        onClick={()=>{setExpanded(!expanded);setControl(false);focus()}}>{expanded?<ChevronDown/>:<ChevronUp/>}</button>
    </div>
  </div>
}
