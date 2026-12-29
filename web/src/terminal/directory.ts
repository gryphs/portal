import { validPath } from '../operations/files/model'
import { unsafePaste } from './commandText'

export type DirectoryHints={reported?:string;selection?:string}
export function safeDirectory(path:string){
  return path.length<=4096&&!unsafePaste(path)&&!/\p{Cf}/u.test(path)&&
    !/^\/(proc|sys|dev)(\/|$)/.test(path)&&validPath(path)&&new TextEncoder().encode(path).length<=4096
}

// Remote programs can emit OSC 7 without being a shell. Treat it solely
// as an untrusted hint, never a request, a URI to open or a new SSH host.
// Parse raw components before decoding so dot segments cannot be hidden
// by browser URL normalization.
export function reportedDirectory(url:string,address:string,hostname?:string){
  if(url.length>12600)return
  const match=/^file:\/\/([A-Za-z0-9._-]{0,253}|\[[0-9a-fA-F:]{2,45}\])(\/[^?#\\]*)$/u.exec(url)
  if(!match||/%(2f|5c)/i.test(match[2]))return
  const host=match[1].replace(/^\[|\]$/g,'').toLowerCase()
  if(host&&host!==address.toLowerCase()&&host!==hostname?.toLowerCase())return
  try{
    const path=decodeURIComponent(match[2]).replace(/(.)\/$/u,'$1')
    if(safeDirectory(path))return path
  }catch{ /* Ignore incomplete percent escapes and malformed UTF-8. */ }
}
