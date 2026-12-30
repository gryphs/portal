export const outputCodec='zstd-v1'
const maxFrame=32*1024
const maxPending=512*1024

type Result=Uint8Array|undefined
type Job={size:number;finish:(data:Result)=>void}

// One decoder per page, including split panes. The WASM heap is much larger
// than a frame. Drop it after the last link is disposed, even on init failure.
let shared:Decoder|undefined
export function acquireDecoder(){
  shared??=new Decoder()
  shared.users++
  return shared
}

class Decoder {
  users=0
  private worker?:Worker
  private jobs=new Map<number,Job>()
  private serial=0
  private watchdog=0
  private initialized=false
  private resolve!:(ok:boolean)=>void
  private init=new Promise<boolean>(resolve=>{this.resolve=resolve})

  constructor(){
    try{
      if(typeof WebAssembly==='undefined')throw new Error()
      const worker=new Worker(new URL('./terminal.worker.ts',import.meta.url),{type:'module',name:'Portal terminal output'})
      this.worker=worker
      this.watch()
      worker.onerror=worker.onmessageerror=()=>this.fail()
      worker.onmessage=({data})=>{
        if(this.worker!==worker)return
        if(!this.initialized){
          if(data?.ready!==true){this.fail();return}
          clearTimeout(this.watchdog)
          this.initialized=true
          this.resolve(true)
          return
        }
        const job=this.jobs.get(data?.id)
        if(!job){this.fail();return}
        this.jobs.delete(data.id)
        clearTimeout(this.watchdog)
        if(this.jobs.size)this.watch()
        // A bad frame affects only the originating terminal. A crashed
        // worker, in contrast, must settle every outstanding request.
        job.finish(data.bytes instanceof Uint8Array&&data.bytes.byteLength===job.size?data.bytes:undefined)
      }
    }catch{this.fail()}
  }
  async available(){return await this.init&&!!this.worker}
  get ready(){return this.initialized&&!!this.worker}
  decode(frame:ArrayBuffer,size:number):Promise<Result>{
    if(!this.initialized||!this.worker)return Promise.resolve(undefined)
    const id=++this.serial,worker=this.worker
    return new Promise(finish=>{
      this.jobs.set(id,{size,finish})
      if(this.jobs.size===1)this.watch()
      try{worker.postMessage({id,frame},[frame])}catch{this.fail()}
    })
  }
  private watch(){
    this.watchdog=window.setTimeout(()=>this.fail(),10_000)
  }
  private fail(){
    clearTimeout(this.watchdog)
    this.worker?.terminate()
    this.worker=undefined
    this.resolve(false)
    for(const job of this.jobs.values())job.finish(undefined)
    this.jobs.clear()
  }
  release(){
    if(--this.users)return
    this.fail()
    shared=undefined
  }
}

// The socket owns this queue. A compressed block, a plain echo and exit can
// arrive in one task burst. Commit to xterm strictly in that order. On loss,
// a new socket starts at the last committed byte, ignoring old worker replies.
export class TerminalFrames {
  private tail?:Promise<void>
  private stopped=false
  pending=0
  framed=false

  constructor(private decoder:Decoder,private output:(bytes:Uint8Array,wireBytes:number)=>void,
    private failed:()=>void){}

  push(frame:ArrayBuffer){
    // FF FF is an escaped leading byte. FF followed by uint16be size
    // marks zstd. A normal key echo has no header or worker hop.
    const raw=new Uint8Array(frame)
    const marked=this.framed&&raw[0]===0xff
    const packed=marked&&raw[1]!==0xff
    const length=frame.byteLength
    const data=marked?raw.subarray(1):raw
    const size=packed?new DataView(frame).getUint16(1):data.length
    if(!size||size>maxFrame||this.pending+size>maxPending)throw new Error()
    if(packed&&(size<512||length<=3||length>=size))throw new Error()
    if(!packed&&!this.tail){
      this.output(data,length)
      return
    }
    this.pending+=size
    const result=packed?this.decoder.decode(frame,size):data
    const tail=Promise.all([this.tail,result]).then(([,bytes])=>{
      if(this.stopped)return
      this.pending-=size
      if(this.tail===tail)this.tail=undefined
      if(!bytes){this.stop();this.failed();return}
      this.output(bytes,length)
    })
    this.tail=tail
  }
  flush(callback:()=>void){
    if(!this.tail){callback();return}
    void this.tail.then(()=>{if(!this.stopped)callback()})
  }
  stop(){this.stopped=true;this.tail=undefined}
}
