import type { Terminal } from '@xterm/xterm'
import { toast } from 'sonner'
import { api, APIError, message, post } from '../api'
import type { Hooks, Target } from './engine'

interface Identity {id:string;secret:string}
interface Ticket {ticket:string}
const maxInput=512*1024

/**
 * One logical PTY, potentially several WebSocket transports. A reconnect
 * capability exists only in this object. No keys, input bytes, queued
 * commands or scrollback are persisted or shared with other tabs.
 */
export class TerminalLink {
  private socket?:WebSocket
  private abort?:AbortController
  private readonly path:string
  private recovery?:Identity
  private finished=false
  private ready=false
  private locked=false
  private received=0
  private parsed=0
  private confirmed=0
  private inputs=0
  private ackTimer=0
  private handshakeTimer=0
  private retryTimer=0
  private expiryTimer=0
  private expires=0
  private attempts=0

  constructor(private terminal:Terminal,private target:Target,private hooks:Hooks,private protect:boolean){
    this.path='hosts/'+target.id+'/terminal'
  }

  start(){
    this.terminal.options.disableStdin=true
    this.hooks.status('connecting')
    void this.open()
  }

  setLocked(value:boolean){
    this.locked=value
    this.terminal.options.disableStdin=!this.ready||value
  }
  resize(){
    if(this.ready)this.control({type:'resize',cols:this.terminal.cols,rows:this.terminal.rows})
  }

  private control(payload:unknown){
    if(this.socket?.readyState===WebSocket.OPEN)this.socket.send(JSON.stringify(payload))
  }

  // A multi-pane confirmation belongs to one exact transport and the
  // reviewed byte positions. No capability or output is written to storage.
  review(){
    const socket=this.socket
    const input=this.inputs
    const output=this.received
    return ()=>!this.finished&&this.ready&&!this.locked&&this.socket===socket&&socket?.readyState===WebSocket.OPEN&&
      socket.bufferedAmount===0&&this.inputs===input&&this.received===output&&this.parsed===output
  }
  send(bytes:Uint8Array<ArrayBuffer>){
    const ws=this.socket
    // Input is ignored while detached. Never replay a keystroke or an
    // incomplete paste, even if an earlier transmission was interrupted.
    if(this.locked||!this.ready||ws?.readyState!==WebSocket.OPEN)return
    if(bytes.length>maxInput||ws.bufferedAmount>1024*1024){
      toast.error('输入过大或连接拥堵，请拆分输入，或通过文件管理上传')
      return
    }
    this.inputs++
    for(let i=0;i<bytes.length;i+=16384)ws.send(bytes.subarray(i,i+16384))
  }

  private ack=()=>{
    clearTimeout(this.ackTimer)
    this.ackTimer=0
    if(!this.ready||this.socket?.readyState!==WebSocket.OPEN||this.parsed<=this.confirmed)return
    // Absolute ACKs are idempotent on a new transport. Older negotiated
    // connections without recovery still use relative byte counts.
    this.control({type:'ack',bytes:this.recovery?this.parsed:this.parsed-this.confirmed})
    this.confirmed=this.parsed
  }

  private output(data:ArrayBuffer){
    const length=data.byteLength
    this.received+=length
    this.hooks.output()
    this.terminal.write(new Uint8Array(data),()=>{
      if(this.finished)return
      this.parsed+=length
      if(this.parsed-this.confirmed>=96*1024)this.ack()
      else if(!this.ackTimer)this.ackTimer=window.setTimeout(this.ack,80)
    })
  }

  private async open(){
    if(this.finished)return
    const resume=this.recovery
    if(resume&&Date.now()>=this.expires){this.end('断线保护已到期，请检查原会话状态');return}
    const controller=new AbortController()
    this.abort=controller
    const timeout=resume?window.setTimeout(()=>controller.abort(),6000):0
    try{
      const data=resume?{...resume,revision:this.target.revision,received:this.received}:
        {revision:this.target.revision,rows:this.terminal.rows,cols:this.terminal.cols,flow:true,resume:this.protect}
      const {ticket}=await post<Ticket>(this.path+(resume?'/resume':'/ticket'),data,{signal:controller.signal,verify:!resume})
      if(this.finished)return
      const ws=new WebSocket('wss://'+location.host+'/api/'+this.path,['portal.v1','ticket.'+ticket])
      this.socket=ws
      ws.binaryType='arraybuffer'
      this.handshakeTimer=window.setTimeout(()=>{
        if(ws===this.socket&&!this.ready){ws.close();this.lost(ws)}
      },resume?8000:25_000)
      ws.onmessage=e=>{
        if(this.finished||ws!==this.socket)return
        if(e.data instanceof ArrayBuffer){
          this.output(e.data)
          return
        }
        try{
          const v=JSON.parse(e.data)
          if(v.type==='ready'){
            if(this.ready||typeof v.id!=='string'||(resume&&(!v.resumed||v.id!==resume.id)))throw new Error()
            clearTimeout(this.handshakeTimer)
            if(!resume&&this.protect&&typeof v.secret==='string')this.recovery={id:v.id,secret:v.secret}
            this.ready=true
            clearTimeout(this.expiryTimer)
            this.expires=0
            this.attempts=0
            this.terminal.options.disableStdin=this.locked
            this.hooks.status('open',undefined,v.id)
            this.resize()
            // The final ACK may have been lost. The browser's in-memory
            // xterm instance still owns all bytes through received.
            if(resume){this.confirmed=0;this.ack();toast.success(this.target.name+' 已恢复原 SSH 会话')}
          }else if(v.type==='latency'&&Number.isFinite(v.ms))this.hooks.latency(v.ms)
          else if(v.type==='error')this.end(v.message||'SSH 连接未成功建立',true)
          else if(v.type==='exit')this.end(v.code===0?'远程会话已结束':'远程进程已退出，状态码 '+v.code)
        }catch{this.end('收到无效的终端消息',true)}
      }
      ws.onclose=()=>this.lost(ws)
      // Browsers also dispatch a close event for transport errors.
      ws.onerror=()=>{}
    }catch(err){
      if(this.finished)return
      if(resume&&(controller.signal.aborted||err instanceof APIError&&
        (err.code==='resume_wait'||err.code==='network'||err.status===429||err.status>=500))){
        this.retry()
        return
      }
      if(resume&&err instanceof APIError&&err.code==='resume_gone')this.recovery=undefined
      this.end(message(err),!resume)
    }finally{
      clearTimeout(timeout)
      if(this.abort===controller)this.abort=undefined
    }
  }

  private lost(ws:WebSocket){
    if(ws!==this.socket||this.finished)return
    this.socket=undefined
    clearTimeout(this.handshakeTimer)
    const wasOpen=this.ready
    this.ready=false
    this.terminal.options.disableStdin=true
    if(!this.recovery){
      this.end(wasOpen?'连接已断开':'WSS 连接失败，请核对 HTTPS 证书和网络状态',!wasOpen)
      return
    }
    if(!this.expires){
      this.expires=Date.now()+45_000
      this.expiryTimer=window.setTimeout(()=>this.end('断线保护已到期，请检查原会话状态'),45_000)
    }
    this.retry()
  }

  private retry(){
    const remaining=this.expires-Date.now()
    if(this.finished||!this.recovery)return
    if(remaining<=0){this.end('无法接回原终端，请核对会话和网络状态');return}
    const ms=[400,900,1500,2500,3500][Math.min(4,this.attempts++)]
    this.hooks.status('recovering','正在接回 '+this.target.name+'，输入已暂停',this.recovery.id)
    clearTimeout(this.retryTimer)
    this.retryTimer=window.setTimeout(()=>void this.open(),Math.min(ms,remaining))
  }

  private end(hint:string,failed=false){
    if(this.finished)return
    this.stop()
    this.hooks.status(failed?'error':'closed',hint)
  }
  stop(){
    if(this.finished)return
    this.finished=true
    this.abort?.abort()
    clearTimeout(this.handshakeTimer)
    clearTimeout(this.ackTimer)
    clearTimeout(this.retryTimer)
    clearTimeout(this.expiryTimer)
    this.terminal.options.disableStdin=true
    const ws=this.socket
    if(this.recovery&&(!this.ready||ws?.readyState!==WebSocket.OPEN)){
      // During a partition the server independently enforces the deadline.
      void api(this.path+'/resume',{
        method:'DELETE',body:{...this.recovery,revision:this.target.revision},
        verify:false,quiet:true,signal:AbortSignal.timeout(5000),
      }).catch(()=>{})
    }
    this.ready=false
    this.recovery=undefined
    this.socket=undefined
    if(ws?.readyState===WebSocket.OPEN)ws.send(JSON.stringify({type:'close'}))
    ws?.close(1000)
  }
}
