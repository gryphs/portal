import { createSHA256 } from 'hash-wasm'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'

// Production bundles this module and both implementations into one Worker.
// No uploads, host identifiers, URLs or session information enter this worker.
const block = 2 * 1024 * 1024

async function hasher(){
  try{
    if(typeof WebAssembly!=='undefined'){
      const wasm=await createSHA256()
      wasm.init()
      return {using:'WebAssembly',push:(b:Uint8Array)=>wasm.update(b),finish:()=>wasm.digest('hex')}
    }
  }catch{ /* Compilation may be disabled by browser policy. */ }
  const js=sha256.create()
  return {using:'JavaScript',push:(b:Uint8Array)=>js.update(b),finish:()=>bytesToHex(js.digest())}
}

async function hash(file:Blob){
  const h=await hasher()
  let previous=0
  for(let offset=0;offset<file.size;offset+=block){
    const part=file.slice(offset,offset+block)
    const bytes=new Uint8Array(await part.arrayBuffer())
    if(bytes.byteLength!==part.size)throw new Error()
    h.push(bytes)
    bytes.fill(0)
    const now=performance.now()
    if(now-previous>90){
      postMessage({processed:offset+part.size,using:h.using})
      previous=now
    }
  }
  postMessage({processed:file.size,digest:h.finish(),using:h.using})
}

onmessage=(e:MessageEvent<Blob>)=>{
  onmessage=null
  void hash(e.data).catch(()=>postMessage({failed:true}))
}
