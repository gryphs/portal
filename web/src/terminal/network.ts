export interface TerminalNetwork {
  ms:number
  rtt:number
  jitter:number
  retransmits?:number
  congested?:boolean
  compressed:boolean
  output:number
  payload:number
}

export function linkCondition({ms,rtt,jitter,congested}:TerminalNetwork){
  if(congested)return '重传较多'
  if(jitter>=80)return '网络波动'
  if(rtt>=200||ms>=350)return '高延迟'
  return ''
}

// Native WebSocket ping/pong is independent of page timers. After an offline
// hint or a missed server heartbeat ask for a fresh round trip. Even a tab
// waking up after a long sleep gets a full probe timeout before reattaching.
export class Heartbeat {
  private timer=0
  private seq=0
  private extra=0
  private lastBeat=0
  paused=false

  constructor(private probe:(seq:number)=>void,private status:(paused:boolean)=>void,private timeout:()=>void){
    window.addEventListener('offline',this.check)
    window.addEventListener('online',this.online)
    this.beat(0,0)
  }
  beat(rtt:number,jitter:number){
    this.extra=Math.min(8000,Math.round(3*rtt+4*jitter))
    if(this.paused)return
    this.schedule()
  }
  private schedule(){
    this.lastBeat=performance.now()
    clearTimeout(this.timer)
    this.timer=window.setTimeout(this.check,12_000+this.extra)
  }
  private check=()=>{
    if(this.paused)return
    this.paused=true
    this.status(true)
    this.probe(++this.seq)
    clearTimeout(this.timer)
    // An OS offline hint can precede any missed heartbeat. Pause input
    // promptly but don't shorten the tolerance for transient path changes.
    const remaining=Math.max(0,12_000+this.extra-(performance.now()-this.lastBeat))
    this.timer=window.setTimeout(this.timeout,remaining+8_000+this.extra)
  }
  private online=()=>{
    if(this.paused)this.probe(this.seq)
  }
  pong(seq:number){
    if(!this.paused||seq!==this.seq)return
    this.paused=false
    this.status(false)
    this.schedule()
  }
  stop(){
    clearTimeout(this.timer)
    window.removeEventListener('offline',this.check)
    window.removeEventListener('online',this.online)
  }
}
