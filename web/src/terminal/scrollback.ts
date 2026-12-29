import type { Terminal, IBuffer, IMarker } from '@xterm/xterm'

export type Source={id:string;terminal:Terminal}
export interface Hit {
  id:string
  row:number
  left:string
  match:string
  right:string
  // Pin independently of the search scan while the tab becomes visible.
  pin:()=>()=>boolean
}
const perTab=8

function marker(t:Terminal,buf:IBuffer,row:number):IMarker|undefined {
  if(buf.type!=='normal'||row<0)return
  return t.registerMarker(row-(buf.baseY+buf.cursorY))
}

// Match the start of one literal occurrence in this display row. Include
// just enough continuation text to cover CJK and soft-wrapped queries.
function matchRow(buf:IBuffer,row:number,re:RegExp,limit:number) {
  if(row<0)return
  const line=buf.getLine(row)
  if(!line)return
  let next=buf.getLine(row+1)
  let text=line.translateToString(!next?.isWrapped)
  const width=text.length
  if(!width)return
  const ends=[width]
  while(next?.isWrapped&&text.length-width<limit&&ends.length<limit+1){
    const following=buf.getLine(row+ends.length+1)
    text+=next.translateToString(!following?.isWrapped)
    next=following
    ends.push(text.length)
  }
  const found=re.exec(text)
  if(!found||found.index>=width)return
  const start=found.index,end=start+found[0].length
  return {
    left:(start>44?'…':'')+text.slice(Math.max(start-44,0),start),
    match:found[0],right:text.slice(end,end+72)+(end+72<text.length?'…':''),
    rows:ends.findIndex(n=>n>=end)+1,
  }
}

function makeHit(source:Source,buf:IBuffer,row:number,pattern:RegExp,limit:number,signal:AbortSignal):Hit|undefined{
  const {id,terminal:t}=source
  const value=matchRow(buf,row,pattern,limit)
  if(!value)return
  const track=marker(t,buf,row)
  if(track)signal.addEventListener('abort',()=>track.dispose(),{once:true})
  const pin=()=>{
    const index=track?.line??row
    const saved=marker(t,buf,index)
    return ()=>{
      try{
        const at=saved?.line??index
        if(!t.element?.isConnected||!t.element.offsetWidth||t.buffer.active!==buf||at<0)return false
        const current=matchRow(buf,at,pattern,limit)
        if(!current||current.match!==value.match||current.left!==value.left)return false
        t.scrollToLine(Math.max(0,at-Math.floor(t.rows/3)))
        t.selectLines(at,at+current.rows-1)
        return true
      }finally{saved?.dispose()}
    }
  }
  return {id,row,pin,...value}
}

// Keep output inside the existing xterm buffers. Scan in short round-robin
// slices and retain only bounded previews. A new search destroys all markers.
export function scan(sources:Source[],query:string,sensitive:boolean,signal:AbortSignal,update:(hits:Hit[],done:boolean)=>void){
  if(!query||query.length>128||signal.aborted)return
  const literal=query.replace(/[.*+?^\x24{}()|[\]\\]/g,'\\$&')
  const re=new RegExp(literal,sensitive?'u':'iu')
  const cursors=sources.map(source=>{
    const t=source.terminal,buf=t.buffer.active
    const last=buf.length-1
    return {source,buf,last,base:marker(t,buf,last),seen:0,hits:0}
  })
  let timer=0
  signal.addEventListener('abort',()=>{
    clearTimeout(timer)
    for(const c of cursors)c.base?.dispose()
  },{once:true})
  const found:Hit[]=[]
  let index=0,reported=0,changed=false
  function step(){
    const until=performance.now()+4
    while(cursors.length&&performance.now()<until){
      if(index>=cursors.length)index=0
      const c=cursors[index]
      const t=c.source.terminal
      let row=(c.base?.line??c.last)-c.seen
      if(!t.element?.isConnected||t.buffer.active!==c.buf)row=-1
      for(let i=0;i<32&&row>=0&&c.hits<perTab;i++,row--,c.seen++){
        const hit=makeHit(c.source,c.buf,row,re,query.length,signal)
        if(hit){c.hits++;found.push(hit);changed=true}
      }
      if(row<0||c.hits===perTab){
        c.base?.dispose()
        cursors.splice(index,1)
      }else index++
    }
    const done=!cursors.length
    if(done||(changed&&performance.now()-reported>75)){
      update([...found],done)
      reported=performance.now()
      changed=false
    }
    if(!done)timer=window.setTimeout(step,0)
  }
  step()
}
