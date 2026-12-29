import { api, nodePath } from '../../api'
import type { NodeInfo } from '../../model'
import type { Entry } from './model'

export type Checksum={version:string;size:number;digest:string}
export type LocalChecksum={digest:string;using:'Web Crypto'|'WebAssembly'|'JavaScript'}

export async function checksum(node:NodeInfo,entry:Entry,signal:AbortSignal){
  const params=new URLSearchParams({path:entry.path,version:entry.version})
  const result=await api<Checksum>(nodePath(node,'files/checksum?'+params),{signal,revision:node.revision})
  if(result.version!==entry.version||result.size!==entry.size||!/^[a-f0-9]{64}$/.test(result.digest)){
    throw new Error('文件版本和校验结果不匹配，请刷新后重试')
  }
  return result
}

export async function localChecksum(file:Blob,signal:AbortSignal,progress:(value:number)=>void):Promise<LocalChecksum>{
  signal.throwIfAborted()
  // The native API requires one contiguous buffer. Bound its use to small
  // inputs; large files are only sliced in the short-lived dedicated worker.
  if(file.size<=2*1024*1024&&crypto.subtle){
    const data=new Uint8Array(await file.arrayBuffer())
    try{
      signal.throwIfAborted()
      if(data.length!==file.size)throw new Error('本地文件大小发生变化')
      const hash=await crypto.subtle.digest('SHA-256',data)
      signal.throwIfAborted()
      const digest=Array.from(new Uint8Array(hash),n=>n.toString(16).padStart(2,'0')).join('')
      return {digest,using:'Web Crypto'}
    }finally{data.fill(0)}
  }

  return new Promise<LocalChecksum>((resolve,reject)=>{
    const worker=new Worker(new URL('./checksum.worker.ts',import.meta.url),{type:'module',name:'Portal file verification'})
    let watchdog=0
    const reset=()=>{
      clearTimeout(watchdog)
      watchdog=window.setTimeout(failed,60_000)
    }
    function finish(){
      clearTimeout(watchdog)
      signal.removeEventListener('abort',cancel)
      worker.terminate()
    }
    function cancel(){finish();reject(new Error('已取消校验'))}
    function failed(){finish();reject(new Error('本地校验失败，请检查文件是否可读及浏览器能否启动 Worker'))}
    signal.addEventListener('abort',cancel,{once:true})
    worker.onerror=worker.onmessageerror=failed
    worker.onmessage=({data})=>{
      const {processed,failed:bad,digest,using}=data
      if(bad||!['WebAssembly','JavaScript'].includes(using)||!Number.isSafeInteger(processed)||processed<0||processed>file.size){
        failed();return
      }
      if(digest!==undefined){
        if(!/^[a-f0-9]{64}$/.test(digest)||processed!==file.size){failed();return}
        finish()
        resolve({digest,using})
      }else{
        reset()
        progress(processed/file.size)
      }
    }
    reset()
    try{worker.postMessage(file)}catch{failed()}
  })
}
