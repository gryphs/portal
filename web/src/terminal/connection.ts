import type { Terminal } from '@xterm/xterm'
import { toast } from 'sonner'
import { api, APIError, message, post } from '../api'
import { acquireDecoder, outputCodec, TerminalFrames } from './decoder'
import { Heartbeat, linkCondition, type TerminalNetwork } from './network'
import type { Hooks, Target } from './engine'

interface Identity {id:string;secret:string}
interface Ticket {ticket:string}
interface Ready {id:string;secret?:string;resumed?:boolean;heartbeat?:boolean}
const maxInput=512*1024
const statusReattach=4001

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
  private lastAck=0
  private handshakeTimer=0
  private retryTimer=0
  private expiryTimer=0
  private expires=0
  private retryAfter=0
  private attempts=0
  private frames?:TerminalFrames
  private heartbeat?:Heartbeat
  private decoder=acquireDecoder()
  private plainOnly=false
  private stats:TerminalNetwork={ms:0,rtt:0,jitter:0,compressed:false,output:0,payload:0}
  private resizeTimer=0
  private lastResize=0

  constructor(private terminal:Terminal,private target:Target,private hooks:Hooks,private protect:boolean){
    this.path='hosts/'+target.id+'/terminal'
  }

  start(){
    this.terminal.options.disableStdin=true
    this.hooks.status('connecting')
    window.addEventListener('online',this.online)
    void this.open()
  }

  private get writable(){
    return !this.finished&&this.ready&&!this.locked&&!this.heartbeat?.paused&&this.socket?.readyState===WebSocket.OPEN
  }
  setLocked(value:boolean){
    if(value!==this.locked)this.inputs++
    this.locked=value
    this.terminal.options.disableStdin=!this.writable
  }
  resize(){
    if(!this.ready||this.heartbeat?.paused||this.resizeTimer)return
    // Merge intermediate drag positions, never keyboard input. Flush the
    // latest dimensions before input, including a full-screen application.
    const wait=Math.min(120,this.stats.rtt/4)-(performance.now()-this.lastResize)
    if(wait>0)this.resizeTimer=window.setTimeout(this.sendSize,wait)
    else this.sendSize()
  }
  private sendSize=()=>{
    clearTimeout(this.resizeTimer)
    this.resizeTimer=0
    if(!this.ready||this.heartbeat?.paused)return
    this.lastResize=performance.now()
    this.control({type:'resize',cols:this.terminal.cols,rows:this.terminal.rows})
  }

  private control(payload:unknown){
    if(this.socket?.readyState===WebSocket.OPEN)this.socket.send(JSON.stringify(payload))
  }

  // A multi-pane confirmation belongs to one exact transport and the
  // reviewed byte positions. No capability or output is written to storage.
  review(){
    const socket=this.socket
    const same=this.inputGuard()
    const output=this.received
    return ()=>same()&&socket?.bufferedAmount===0&&!this.frames?.pending&&!this.resizeTimer&&
      this.received===output&&this.parsed===output
  }
  // Used for asynchronous clipboard reads. The logical link survives an
  // interruption, but an input operation must never cross that boundary.
  inputGuard(){
    const ws=this.socket,inputs=this.inputs
    return ()=>this.writable&&ws===this.socket&&inputs===this.inputs
  }
  send(bytes:Uint8Array<ArrayBuffer>){
    const ws=this.socket
    // Input is ignored while detached. Never replay a keystroke or an
    // incomplete paste, even if an earlier transmission was interrupted.
    if(!this.writable||!ws)return
    if(bytes.length>maxInput||ws.bufferedAmount+bytes.length>1024*1024){
      toast.error('输入过大或连接拥堵，请拆分输入，或通过文件管理上传')
      return
    }
    if(this.resizeTimer)this.sendSize()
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
    this.lastAck=performance.now()
  }

  private output=(bytes:Uint8Array,payload:number)=>{
    const length=bytes.byteLength
    this.received+=length
    this.stats.output=this.received
    this.stats.payload+=payload
    this.hooks.output()
    this.terminal.write(bytes,()=>{
      if(this.finished)return
      this.parsed+=length
      // Keep even the smallest proxy window moving. Cap sustained ACK
      // frequency so a burst after TCP recovery doesn't exhaust input limits.
      const weak=!!linkCondition(this.stats)
      const urgent=this.parsed-this.confirmed>=(weak?16:32)*1024
      const delay=urgent?Math.max(0,8-(performance.now()-this.lastAck)):weak?20:48
      if(!delay)this.ack()
      else if(urgent||!this.ackTimer){
        clearTimeout(this.ackTimer)
        this.ackTimer=window.setTimeout(this.ack,delay)
      }
    })
  }

  private monitor(ws:WebSocket,id:string){
    this.heartbeat=new Heartbeat(seq=>this.control({type:'probe',seq}),paused=>{
      this.terminal.options.disableStdin=!this.writable
      if(paused){
        this.inputs++ // Invalidate pending input reviews, including after a good probe.
        this.hooks.status('waiting','正在检测网络，输入已暂停',id)
      }else{
        this.hooks.status('open',undefined,id)
        this.sendSize()
      }
    },()=>this.abandon(ws))
  }

  private abandon(ws:WebSocket){
    if(this.socket!==ws||this.finished)return
    ws.close(this.recovery?statusReattach:1000)
    this.lost(ws)
  }

  private async open(){
    if(this.finished||this.abort||this.socket)return
    const resume=this.recovery
    if(resume&&Date.now()>=this.expires){this.end('断线保护已到期，请检查原会话状态');return}
    const controller=new AbortController()
    this.abort=controller
    const extra=Math.min(6000,Math.round(3*this.stats.rtt+4*this.stats.jitter))
    const timeout=resume?window.setTimeout(()=>controller.abort(),6000+extra):0
    try{
      const codec=resume&&this.stats.compressed&&!this.plainOnly&&this.decoder.ready?outputCodec:undefined
      const data=resume?{...resume,revision:this.target.revision,received:this.received,codec}:
        {revision:this.target.revision,rows:this.terminal.rows,cols:this.terminal.cols,flow:true,resume:this.protect}
      const {ticket}=await post<Ticket>(this.path+(resume?'/resume':'/ticket'),data,{signal:controller.signal,verify:!resume})
      if(this.finished)return
      const ws=new WebSocket('wss://'+location.host+'/api/'+this.path,['portal.v1','ticket.'+ticket])
      this.socket=ws
      ws.binaryType='arraybuffer'
      this.handshakeTimer=window.setTimeout(()=>this.abandon(ws),resume?8000+extra:25_000)
      this.listen(ws,resume,!!codec)
    }catch(err){
      if(this.finished)return
      if(resume&&(controller.signal.aborted||err instanceof APIError&&
        (err.code==='resume_wait'||err.code==='network'||err.code==='format'||err.status===429||err.status>=500))){
        this.retry(err instanceof APIError?err.retryAfter*1000:0)
        return
      }
      if(resume&&err instanceof APIError&&err.code==='resume_gone')this.recovery=undefined
      this.end(message(err),!resume)
    }finally{
      clearTimeout(timeout)
      if(this.abort===controller)this.abort=undefined
    }
  }

  private connected(ws:WebSocket,resume:Identity|undefined,v:Ready){
    if(this.ready||typeof v.id!=='string'||!v.id||(resume&&(v.resumed!==true||v.id!==resume.id)))throw new Error()
    clearTimeout(this.handshakeTimer)
    if(!resume&&this.protect&&typeof v.secret==='string')this.recovery={id:v.id,secret:v.secret}
    this.ready=true
    clearTimeout(this.expiryTimer)
    this.expires=0
    this.retryAfter=0
    this.attempts=0
    this.stats={ms:0,rtt:0,jitter:0,compressed:false,output:this.stats.output,payload:this.stats.payload}
    if(v.heartbeat===true)this.monitor(ws,v.id)
    this.terminal.options.disableStdin=!this.writable
    this.hooks.status('open',undefined,v.id)
    this.hooks.network({...this.stats})
    this.sendSize()
    // The final ACK may have been lost. The browser's in-memory
    // xterm instance still owns all bytes through received.
    if(resume){this.confirmed=0;toast.success(this.target.name+' 已恢复原 SSH 会话，请核对中断前的输入')}
    this.ack()
  }

  private listen(ws:WebSocket,resume:Identity|undefined,requested:boolean){
    let exiting=false
    const frames=new TerminalFrames(this.decoder,this.output,()=>{
      if(this.socket!==ws)return
      this.plainOnly=true
      if(!this.recovery||exiting){this.end('终端输出解压失败，请核对远端状态',true);return}
      this.abandon(ws)
    })
    this.frames=frames
    ws.onmessage=e=>{
      if(this.finished||ws!==this.socket||exiting)return
      try{
        if(e.data instanceof ArrayBuffer){
          // Legacy direct stdout may precede ready. A protected stream
          // must confirm the session identity before we accept any bytes.
          if(this.protect&&!this.ready)throw new Error()
          frames.push(e.data)
          return
        }
        const v=JSON.parse(e.data)
        if(v.type==='ready'){
          this.connected(ws,resume,v)
          if(!requested&&!this.plainOnly&&v.codec===outputCodec)void this.decoder.available().then(ok=>{
            if(!ok||this.socket!==ws||!this.ready)return
            requested=true
            this.control({type:'codec',name:outputCodec})
          })
        }else if(v.type==='codec'){
          if(!this.ready||!requested||frames.framed||v.name!==outputCodec)throw new Error()
          frames.framed=true
          this.stats.compressed=true
          this.hooks.network({...this.stats})
        }else if(v.type==='latency'&&Number.isFinite(v.ms)){
          this.stats.ms=v.ms
          this.stats.rtt=Number.isFinite(v.rtt)?v.rtt:v.ms
          this.stats.jitter=Number.isFinite(v.jitter)?v.jitter:0
          this.stats.retransmits=Number.isSafeInteger(v.retransmits)?v.retransmits:undefined
          this.stats.congested=v.congested===true
          this.heartbeat?.beat(this.stats.rtt,this.stats.jitter)
          this.hooks.network({...this.stats})
        }else if(v.type==='pong')this.heartbeat?.pong(v.seq)
        else if(v.type==='error')this.end(v.message||'SSH 连接未成功建立',true)
        else if(v.type==='exit'){
          exiting=true
          this.ready=false
          this.recovery=undefined
          this.terminal.options.disableStdin=true
          this.heartbeat?.stop()
          frames.flush(()=>this.end(v.code===0?'远程会话已结束':'远程进程已退出，状态码 '+v.code))
        }
      }catch{this.end('收到无效的终端消息',true)}
    }
    ws.onclose=()=>{if(!exiting)this.lost(ws)}
    // Browsers also dispatch a close event for transport errors.
    ws.onerror=()=>{}
  }

  private releaseTransport(){
    this.frames?.stop()
    this.frames=undefined
    this.heartbeat?.stop()
    this.heartbeat=undefined
    clearTimeout(this.resizeTimer)
    this.resizeTimer=0
    clearTimeout(this.ackTimer)
    this.ackTimer=0
    clearTimeout(this.handshakeTimer)
    this.ready=false
    this.socket=undefined
    this.terminal.options.disableStdin=true
  }

  private lost(ws:WebSocket){
    if(ws!==this.socket||this.finished)return
    const wasOpen=this.ready
    this.releaseTransport()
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

  private online=()=>{
    if(!this.recovery||!this.expires||this.socket||this.abort)return
    clearTimeout(this.retryTimer)
    this.retryTimer=window.setTimeout(()=>void this.open(),Math.max(this.retryAfter-Date.now(),Math.random()*600))
  }
  private retry(minDelay=0){
    const remaining=this.expires-Date.now()
    if(this.finished||!this.recovery)return
    if(remaining<=0){this.end('无法接回原终端，请核对会话和网络状态');return}
    const backoff=[400,900,1500,2500,3500][Math.min(4,this.attempts++)]
    this.retryAfter=Date.now()+minDelay
    const ms=Math.max(minDelay,backoff*(0.8+Math.random()*0.4))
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
    window.removeEventListener('online',this.online)
    clearTimeout(this.retryTimer)
    clearTimeout(this.expiryTimer)
    const ws=this.socket
    if(this.recovery&&(!this.ready||ws?.readyState!==WebSocket.OPEN)){
      // During a partition the server independently enforces the deadline.
      void api(this.path+'/resume',{
        method:'DELETE',body:{...this.recovery,revision:this.target.revision},
        verify:false,quiet:true,signal:AbortSignal.timeout(5000),
      }).catch(()=>{})
    }
    this.recovery=undefined
    this.releaseTransport()
    this.decoder.release()
    if(ws?.readyState===WebSocket.OPEN)ws.send(JSON.stringify({type:'close'}))
    ws?.close(1000)
  }
}
