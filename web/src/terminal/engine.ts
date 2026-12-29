import { Terminal, type ITheme } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { SearchAddon } from '@xterm/addon-search'
import { Unicode11Addon } from '@xterm/addon-unicode11'
import type { WebglAddon } from '@xterm/addon-webgl'
import { toast } from 'sonner'
import { message, post } from '../api'
import { download, remember, setting } from '../format'
import type { NodeInfo } from '../model'
import '@xterm/xterm/css/xterm.css'

export type Target = Pick<NodeInfo,'id'|'name'|'address'|'user'|'port'|'revision'|'fingerprint'>
export type Phase = 'connecting' | 'open' | 'closed' | 'error'
export type TerminalAction = 'search' | 'copy' | 'paste' | 'duplicate' | 'split' | 'close' | 'zoomIn' | 'zoomOut' | 'zoomReset'
export interface Hooks {
  status: (state:Phase, hint?:string, id?:string)=>void
  latency:(value:number)=>void
  size: (data:{cols:number;rows:number})=>void
  bell: ()=>void
  action: (name:TerminalAction)=>void
  paste: (text:string)=>void
  results: (current:number,total:number)=>void
  renderer: (gpu:boolean)=>void
  scroll: (atBottom:boolean)=>void
}

const midnight: ITheme = {
  background:'#0b0e16',foreground:'#dee4f7',cursor:'#a8c0ff',cursorAccent:'#141927',
  selectionBackground:'#475e9780',selectionInactiveBackground:'#41567c70',
  black:'#465069',brightBlack:'#7584a5',red:'#ff778b',brightRed:'#ff9d9f',
  green:'#57dda7',brightGreen:'#88efb6',yellow:'#f5c47c',brightYellow:'#ffe299',
  blue:'#779cff',brightBlue:'#94b6ff',magenta:'#c398ff',brightMagenta:'#dcb5ff',
  cyan:'#6ad5e7',brightCyan:'#8aecf2',white:'#d5deef',brightWhite:'#f6f7ff',
}
export const themes: Record<'midnight'|'graphite'|'paper',ITheme> = {
  midnight,
  graphite:{...midnight,background:'#151515',foreground:'#eceae5',cursor:'#67e8be',selectionBackground:'#669d9480',blue:'#86adf1'},
  paper:{background:'#fbfbfc',foreground:'#1c2234',cursor:'#345dee',cursorAccent:'#fff',selectionBackground:'#b2c5ef90',
    black:'#182135',brightBlack:'#61708a',red:'#bd243d',brightRed:'#ae3238',green:'#057244',brightGreen:'#0a7155',
    yellow:'#975408',brightYellow:'#915200',blue:'#264dd7',brightBlue:'#2e5ad6',magenta:'#9233ba',brightMagenta:'#7135cc',
    cyan:'#086998',brightCyan:'#037472',white:'#565f70',brightWhite:'#364059'},
}
export type TerminalPrefs = {
  fontSize:number
  palette:keyof typeof themes
  cursor:'block'|'bar'|'underline'
  blink:boolean
  webgl:boolean
  scrollback:number
}
export function preferences():TerminalPrefs {
  const size=Number(setting('term.size','14'))
  const palette=setting('term.palette','midnight')
  const cursor=setting('term.cursor','block')
  const lines=Number(setting('term.lines','5000'))
  return {
    fontSize:Number.isInteger(size)&&size>=10&&size<=24 ? size : 14,
    palette:palette==='graphite'||palette==='paper'?palette:'midnight',
    cursor:cursor==='bar'||cursor==='underline'?cursor:'block',
    blink:setting('term.blink','yes')==='yes', webgl:setting('term.webgl','no')==='yes',
    scrollback:[1000,5000,10000,20000].includes(lines)?lines:5000,
  }
}
export function savePreferences(p:TerminalPrefs) {
  remember('term.size',String(p.fontSize))
  remember('term.palette',p.palette)
  remember('term.cursor',p.cursor)
  remember('term.blink',p.blink?'yes':'no')
  remember('term.webgl',p.webgl?'yes':'no')
  remember('term.lines',String(p.scrollback))
}

const encoder = new TextEncoder()
const family = '"JetBrains Mono", "SFMono-Regular", Consolas, "Liberation Mono", "Noto Sans SC Variable", monospace'

function keyAction(e:KeyboardEvent):TerminalAction | null {
  const key=e.key.toLowerCase()
  if ((e.ctrlKey && e.shiftKey) || e.metaKey) {
    if (key==='c') return 'copy'
    if (key==='f') return 'search'
    if (key==='v') return 'paste'
  }
  if (e.altKey && e.shiftKey && key==='d') return 'split'
  if (e.altKey && e.shiftKey && key==='t') return 'duplicate'
  if (e.altKey && e.shiftKey && key==='w') return 'close'
  if (e.ctrlKey || e.metaKey) {
    if (key==='+'||key==='=') return 'zoomIn'
    if (key==='-') return 'zoomOut'
    if (key==='0') return 'zoomReset'
  }
  return null
}

/** One engine owns one PTY and one renderer for the entire lifetime of its tab. */
export class TerminalEngine {
  readonly terminal: Terminal
  readonly search = new SearchAddon({highlightLimit:500})
  private readonly fit = new FitAddon()
  private readonly observer: ResizeObserver
  private readonly hooks: Hooks
  private readonly element: HTMLDivElement
  private readonly target: Target
  private gpu?: WebglAddon
  private gpuRequested = false
  private socket?: WebSocket
  private abort?: AbortController
  private fitFrame = 0
  private ackTimer = 0
  private parsed = 0
  private disposed = false
  private ready = false
  private generation = 0

  constructor(element:HTMLDivElement,target:Target,options:TerminalPrefs,hooks:Hooks) {
    this.element=element
    this.hooks=hooks
    this.target=target
    this.terminal=new Terminal({
      allowProposedApi:true,allowTransparency:false,disableStdin:true,convertEol:false,
      cursorBlink:options.blink,cursorStyle:options.cursor,cursorInactiveStyle:'outline',fontFamily:family,
      fontSize:options.fontSize,fontWeight:'400',fontWeightBold:'700',scrollback:options.scrollback,
      lineHeight:1.26,letterSpacing:0,theme:themes[options.palette],logLevel:'off',rightClickSelectsWord:true,
      linkHandler:{activate:()=>toast.info('请手动核对终端中的外部链接')},
      windowOptions:{}, drawBoldTextInBrightColors:true,scrollOnUserInput:true,
    })
    const t=this.terminal
    t.loadAddon(this.fit)
    t.loadAddon(this.search)
    t.loadAddon(new Unicode11Addon())
    t.unicode.activeVersion='11'
    // Remote programs have no implicit access to the browser clipboard.
    t.parser.registerOscHandler(52,()=>true)
    t.open(element)
    t.onData(value=>this.send(encoder.encode(value)))
    t.onBinary(value=>this.send(Uint8Array.from(value,c=>c.charCodeAt(0)&255)))
    t.onBell(hooks.bell)
    t.onScroll(()=>{ const b=t.buffer.active; hooks.scroll(b.viewportY>=b.baseY) })
    t.onResize(size=>{
      hooks.size(size)
      if (this.ready) this.control({type:'resize',...size})
    })
    this.search.onDidChangeResults(e=>hooks.results(e.resultIndex+1,e.resultCount))
    t.attachCustomKeyEventHandler(event=>{
      const action=keyAction(event)
      if (action) {
        if (event.type==='keydown') { event.preventDefault(); hooks.action(action) }
        return false
      }
      if ((event.metaKey || (event.ctrlKey&&event.shiftKey))&&event.key.toLowerCase()==='k') return false
      if (event.altKey && !event.ctrlKey && !event.shiftKey && /^[1-9t]$/i.test(event.key)) return false
      return true
    })
    element.addEventListener('paste',this.onPaste,true)
    this.observer=new ResizeObserver(()=>this.resize())
    this.observer.observe(element)
    this.apply(options)
    this.fitNow()
    void document.fonts.load(`${options.fontSize}px "JetBrains Mono"`).then(()=>this.resize()).catch(()=>{})
    void this.connect()
  }

  private onPaste=(e:ClipboardEvent)=>{
    e.preventDefault()
    e.stopPropagation()
    const value=e.clipboardData?.getData('text/plain')
    if (value) this.hooks.paste(value)
  }

  apply(options:TerminalPrefs) {
    const t=this.terminal
    t.options.fontSize=options.fontSize
    t.options.cursorStyle=options.cursor
    t.options.cursorBlink=options.blink
    t.options.theme=themes[options.palette]
    t.options.scrollback=options.scrollback
    if (options.webgl!==this.gpuRequested) {
      this.gpuRequested=options.webgl
      if (!options.webgl) this.disableGPU()
      else void this.enableGPU()
    }
    this.resize()
  }
  private async enableGPU() {
    try {
      const { WebglAddon }=await import('@xterm/addon-webgl')
      if (this.disposed || !this.gpuRequested || this.gpu) return
      const renderer=new WebglAddon()
      this.terminal.loadAddon(renderer)
      this.gpu=renderer
      renderer.onContextLoss(()=>this.disableGPU())
      this.hooks.renderer(true)
    } catch {
      if (!this.disposed) { this.disableGPU(); toast.info('WebGL 不可用，已使用标准终端渲染') }
    }
  }
  private disableGPU(){
    this.gpu?.dispose()
    this.gpu=undefined
    this.hooks.renderer(false)
    this.resize()
  }
  resize() {
    if (this.disposed || this.fitFrame) return
    this.fitFrame=requestAnimationFrame(()=>{this.fitFrame=0;this.fitNow()})
  }
  private fitNow() {
    if (this.disposed || this.element.clientWidth<40 || this.element.clientHeight<24) return
    const dims=this.fit.proposeDimensions()
    if (dims && Number.isFinite(dims.cols) && Number.isFinite(dims.rows)) {
      this.terminal.resize(Math.max(2,Math.min(500,dims.cols)),Math.max(1,Math.min(250,dims.rows)))
    }
  }
  private control(payload:unknown) {
    if (this.socket?.readyState===WebSocket.OPEN) this.socket.send(JSON.stringify(payload))
  }
  private send(bytes:Uint8Array<ArrayBuffer>) {
    const ws=this.socket
    if (!this.ready || ws?.readyState!==WebSocket.OPEN) return
    if (bytes.length>512*1024 || ws.bufferedAmount>1024*1024) {
      toast.error('输入过大或连接拥堵，请拆分输入，或通过文件管理上传')
      return
    }
    for (let i=0;i<bytes.length;i+=16384) ws.send(bytes.subarray(i,i+16384))
  }
  private ack=()=>{
    clearTimeout(this.ackTimer)
    this.ackTimer=0
    if (this.parsed) this.control({type:'ack',bytes:this.parsed})
    this.parsed=0
  }
  private stop() {
    this.generation++
    this.ready=false
    this.terminal.options.disableStdin=true
    this.abort?.abort()
    this.socket?.close()
    this.socket=undefined
    clearTimeout(this.ackTimer)
    this.ackTimer=0
    this.parsed=0
  }
  async connect(){
    this.stop()
    const gen=this.generation
    const controller=new AbortController()
    this.abort=controller
    this.hooks.status('connecting')
    this.fitNow()
    const t=this.terminal
    if (gen>1) { t.reset(); t.clear() }
    let finished=false
    const report=(state:Phase, hint?:string,id?:string) => {
      if (gen!==this.generation || this.disposed || finished) return
      this.ready=state==='open'
      t.options.disableStdin=!this.ready
      this.hooks.status(state,hint,id)
      if (state==='error'||state==='closed') finished=true
    }
    try {
      const grant=await post<{ticket:string}>('hosts/'+this.target.id+'/terminal/ticket',{
        revision:this.target.revision,rows:t.rows,cols:t.cols,flow:true,
      },{signal:controller.signal})
      if (this.disposed||gen!==this.generation) return
      const url='wss://'+location.host+'/api/hosts/'+this.target.id+'/terminal'
      const ws=new WebSocket(url,['portal.v1','ticket.'+grant.ticket])
      this.socket=ws
      ws.binaryType='arraybuffer'
      ws.onmessage=event=>{
        if (this.disposed||gen!==this.generation||finished) return
        if (event.data instanceof ArrayBuffer) {
          const length=event.data.byteLength
          t.write(new Uint8Array(event.data),()=>{
            if (this.disposed||gen!==this.generation||finished) return
            this.parsed+=length
            if (this.parsed>=96*1024) this.ack()
            else if (!this.ackTimer) this.ackTimer=window.setTimeout(this.ack,80)
          })
          return
        }
        try {
          const v=JSON.parse(event.data)
          if (v.type==='ready') {
            report('open',undefined,v.id)
            this.control({type:'resize',rows:t.rows,cols:t.cols})
          } else if (v.type==='latency'&&Number.isFinite(v.ms)) this.hooks.latency(v.ms)
          else if (v.type==='error') report('error',v.message || 'SSH 连接未成功建立')
          else if (v.type==='exit') report('closed',v.code===0?'远程会话已结束':'远程进程已退出，状态码 '+v.code)
        } catch { report('error','收到无效的终端消息');ws.close() }
      }
      ws.onerror=()=>report('error','WSS 连接失败，请核对 HTTPS 证书和网络状态')
      ws.onclose=()=>report('closed','连接已断开')
    } catch (err) {
      if (!controller.signal.aborted) report('error',message(err))
    }
  }
  async copy() {
    if (!this.terminal.hasSelection()) {toast.info('请先选中要复制的终端文本');return}
    try { await navigator.clipboard.writeText(this.terminal.getSelection());toast.success('已复制选区') }
    catch {toast.error('请允许浏览器写入剪贴板')}
  }
  async paste() {
    try {
      const value=await navigator.clipboard.readText()
      if (value&&!this.disposed) this.hooks.paste(value)
    } catch {toast.error('请允许浏览器读取剪贴板，或使用系统粘贴操作')}
  }
  find(query:string,forward:boolean,caseSensitive:boolean,incremental=false) {
    if (!query) {this.search.clearDecorations();this.hooks.results(0,0);return}
    const options={caseSensitive,incremental,decorations:{
      matchBackground:'#805d1f',matchOverviewRuler:'#e2b363',activeMatchBackground:'#be741b',activeMatchColorOverviewRuler:'#ffb13b',
    }}
    if (forward) this.search.findNext(query,options)
    else this.search.findPrevious(query,options)
  }
  saveText(){
    const buffer=this.terminal.buffer.active
    const lines:string[]=[]
    for(let i=0;i<buffer.length;i++){
      const line=buffer.getLine(i)
      if (!line) continue
      const text=line.translateToString(true)
      if (line.isWrapped && lines.length) lines[lines.length-1]+=text
      else lines.push(text)
    }
    download(new Blob([lines.join('\n').trimEnd()+'\n'],{type:'text/plain;charset=utf-8'}),this.target.name+'-'+new Date().toISOString().slice(0,10)+'.txt')
  }
  focus(){if (!this.disposed) this.terminal.focus()}
  disconnect(){this.stop();this.hooks.status('closed','已主动断开')}
  dispose(){
    this.disposed=true
    this.stop()
    this.observer.disconnect()
    this.element.removeEventListener('paste',this.onPaste,true)
    cancelAnimationFrame(this.fitFrame)
    this.terminal.dispose()
  }
}
