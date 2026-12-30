import { useState } from 'react'
import { Activity, ArrowRightToLine, RefreshCw, SquarePen } from 'lucide-react'
import { bytes, connection, cx } from '../format'
import { Actions, Button, Field, Modal, Notice, Tip } from '../ui'
import { linkCondition, type TerminalNetwork } from './network'
import type { Target } from './engine'
import type { Review } from './MultiFill'
import { validCommand } from './commandText'

interface StatusProps {
  network:TerminalNetwork
  target:Target
  focus:()=>void
  draft?:()=>void
}

export function NetworkStatus({network,target,focus,draft}:StatusProps){
  const [shown,setShown]=useState(false)
  const {ms,rtt,jitter,compressed,output,payload}=network
  const condition=linkCondition(network)
  const label=ms?ms+' ms':'测量中'
  const saved=output-payload
  return <>
    <Tip label={['终端网络',condition,label,compressed?'WASM 解压':'原始传输'].filter(Boolean).join(' · ')}>
      <button type="button" className={cx('term-latency',!!condition&&'weak')} aria-label="终端网络" onClick={()=>setShown(true)}>
        <Activity/><span>{condition&&condition+' '}{label}</span>
      </button>
    </Tip>
    {shown&&<Modal title="终端网络" description={target.name+' · '+connection(target)} onClose={()=>{setShown(false);focus()}}>
      <div className="term-network-detail">
        <div><span>浏览器到 Portal</span><strong>{condition||'往返延迟'} · {label}</strong></div>
        <div><span>平滑延迟 / 抖动</span><strong>{ms?rtt+' / '+jitter+' ms':'测量中'}</strong></div>
        {network.retransmits!=null&&<div><span>上次心跳间隔内的 TCP 重传</span><strong>{network.retransmits} 段</strong></div>}
        <div><span>终端输出</span><strong>{compressed?'Zstd · WASM 解压':'原始传输'}</strong></div>
        <div><span>原始字节 / 传输负载</span><strong>{bytes(output)} / {bytes(payload)}</strong></div>
        {saved>0&&<div><span>累计节省</span><strong>{bytes(saved)} · {Math.round(100*saved/output)}%</strong></div>}
      </div>
      <p className="small muted">统计仅含本会话交给终端的输出，每次心跳更新。延迟不含节点 SSH 耗时，抖动表示往返时间的波动。</p>
      {draft&&<>
        <Notice tone={condition?'warning':'info'}>如果按键回显较慢，可以先在本地编辑整行，再一次填入终端。</Notice>
        <Actions><Button icon={SquarePen} onClick={()=>{setShown(false);draft()}}>本地编辑单行</Button></Actions>
      </>}
    </Modal>}
  </>
}

// Deliberate, visible opt-in only. Predicting echo in the real PTY could
// expose passwords, duplicate characters or corrupt an alternate screen.
export function LocalLine({target,review,close}:{target:Target;review:()=>Review|undefined;close:()=>void}){
  const [text,setText]=useState('')
  const [snapshot,setSnapshot]=useState(review)
  const valid=validCommand(text)
  const send=()=>{
    if(!snapshot||!valid||!snapshot.fill(text)){setSnapshot(undefined);return}
    close()
  }
  return <Modal title="本地编辑单行" description={target.name+' · '+connection(target)} onClose={close}>
    <div className="form-stack">
      <Field label="待填入文本" hint={text&&!valid?'仅支持可见的单行文本，最多 1024 个字符。':'内容在本页明文显示，请勿输入密码、密钥或令牌。'}>
        <textarea className="text-area mono term-line-editor" aria-label="待填入文本" autoFocus autoComplete="off"
          spellCheck={false} autoCapitalize="off" autoCorrect="off" dir="ltr" maxLength={2048}
          value={text} onChange={e=>setText(e.target.value)} aria-invalid={!!text&&!valid}
          onKeyDown={e=>{if(e.key==='Enter'&&!e.nativeEvent.isComposing)e.preventDefault()}}/>
      </Field>
      {snapshot?<div>
        <div className="small muted">远端光标所在行</div>
        <code className="term-line-snapshot" dir="ltr">{snapshot.line||'（空行）'}</code>
      </div>:<Notice tone="warning">终端状态已变化或暂时无法核对，请等待输出结束并退出全屏程序，再重新核对。</Notice>}
      <Notice>请确认目标正在等待命令。填入时不会附带回车，远端程序仍可能立即使用这些字符。</Notice>
    </div>
    <Actions>
      <Button onClick={close}>取消</Button>
      {snapshot?<Button icon={ArrowRightToLine} variant="primary" disabled={!valid} onClick={send}>填入终端</Button>:
        <Button icon={RefreshCw} onClick={()=>setSnapshot(review())}>重新核对</Button>}
    </Actions>
  </Modal>
}
