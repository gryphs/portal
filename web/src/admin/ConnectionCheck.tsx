import { useEffect, useRef, useState } from 'react'
import { Activity, RefreshCw } from 'lucide-react'
import { useWorkspace } from '../workspace'
import { Actions, Button, Modal, Notice } from '../ui'

type Measurement={handshake?:number;times:number[];error?:string}
const protocol='portal.health.v1'
const millis=(n:number)=>n<0.1?'< 0.1 ms':n.toFixed(1)+' ms'

// Only the current public page ID accompanies the protocol. Authentication
// comes from the same-origin HttpOnly cookie. No terminal ticket is used.
function probe(id:string,update:(value:Measurement)=>void){
  const start=performance.now()
  let socket:WebSocket
  const times:number[]=[]
  let handshake:number|undefined
  let sent=0
  let done=false
  try{
    socket=new WebSocket('wss://'+location.host+'/api/diagnostics/ws',[protocol,'page.'+id])
  }catch{
    update({times,error:'浏览器无法创建安全 WebSocket，请检查浏览器策略和当前入口地址。'})
    return
  }
  socket.binaryType='arraybuffer'
  const timer=window.setTimeout(()=>finish('检测超时，请检查入口网络和 WebSocket 支持。'),9000)
  function finish(error?:string,silent=false){
    if(done)return
    done=true
    clearTimeout(timer)
    socket.close()
    if(!silent)update({handshake,times:times.slice(),error})
  }
  function next(){
    update({handshake,times:times.slice()})
    sent=performance.now()
    socket.send(new Uint8Array([0x50,times.length+1]))
  }
  socket.onopen=()=>{
    if(done)return
    if(socket.protocol!==protocol){finish('入口未协商预期的检测协议，请确认平台版本。');return}
    handshake=performance.now()-start
    next()
  }
  socket.onmessage=event=>{
    if(done)return
    const data=new Uint8Array(event.data)
    if(data.length!==2||data[0]!==0x51||data[1]!==times.length+1){
      finish('未收到预期的二进制响应，请确认入口地址与连接安全。')
      return
    }
    times.push(performance.now()-sent)
    if(times.length<3)next()
    else finish()
  }
  socket.onerror=socket.onclose=()=>finish(handshake===undefined?
    '无法建立连接。请核对证书与登录状态，确认管理网络允许 WebSocket 升级，且本账号没有并行检测。':
    '二进制传输中断，请核对网络、会话与 WebSocket 转发设置。')
  return ()=>finish(undefined,true)
}

export function ConnectionCheck(){
  const {me}=useWorkspace()
  const [result,setResult]=useState<Measurement>()
  const cancel=useRef<(()=>void)|undefined>(undefined)
  useEffect(()=>()=>cancel.current?.(),[])
  function check(){
    cancel.current?.()
    setResult({times:[]})
    cancel.current=probe(me.id,setResult)
  }
  function close(){
    cancel.current?.()
    setResult(undefined)
  }
  const busy=result&&!result.error&&result.times.length<3
  return <div className="setting-item">
    <Activity/>
    <div className="grow">
      <h3>终端连接诊断</h3>
      <p>检测浏览器到平台的 WSS 通道</p>
    </div>
    <Button size="sm" onClick={check}>检测连接</Button>
    {result&&<Modal title="终端连接诊断" onClose={close} description="仅测试当前浏览器和平台之间的加密连接。不会登录任何节点，也不会打开 SSH 终端。">
      <div className="form-stack">
        <dl className="data-lines">
          <div><dt>平台入口</dt><dd className="mono">{location.host}</dd></div>
          <div><dt>安全上下文</dt><dd>{isSecureContext?'可用':'不可用'}</dd></div>
          <div><dt>WSS 建连</dt><dd className="mono">{result.handshake!==undefined?millis(result.handshake):busy?'连接中…':'未完成'}</dd></div>
          <div><dt>双向数据</dt><dd className="mono">{result.times.length} / 3</dd></div>
          <div><dt>往返耗时</dt><dd className="mono">{result.times.map(millis).join(' · ')||'—'}</dd></div>
        </dl>
        <div role="status">{result.error?<Notice tone="error">{result.error}</Notice>:busy?
          <Notice>正在检测 WebSocket 握手及二进制收发…</Notice>:
          <Notice tone="positive">WSS 收发正常。若仍无法连接节点，请检查节点状态、SSH 凭据和主机指纹。</Notice>}</div>
      </div>
      <Actions>
        <Button onClick={close}>{busy?'取消检测':'关闭'}</Button>
        <Button variant="primary" icon={RefreshCw} busy={busy} onClick={check}>重新检测</Button>
      </Actions>
    </Modal>}
  </div>
}
