export type Kind='dir'|'file'|'link'|'special'
export type Entry={
  name:string;path:string;kind:Kind;size:number;modified:string;mode:string;permissions:string
  uid:number;gid:number;version:string;specialMode:boolean
}
export type Directory={path:string;items:Entry[];skipped:number}
export type TextFile=Entry&{content:string;digest:string}
export type Action='rename'|'chmod'|'mkdir'
export const names:Record<Kind,string>={dir:'目录',file:'文件',link:'符号链接',special:'特殊文件'}
export const maxEdit=1<<20
export const maxTransfer=512<<20
const utf8=new TextEncoder()
// Mirror linux.validTextPath. Keep ZWNJ/ZWJ for natural language and emoji.
export const validName=(v:string)=>!!v.trim()&&v!=='.'&&v!=='..'&&!/[/\p{Cc}\p{Cs}\u2028\u2029\ufffd]|(?![\u200c\u200d])\p{Cf}/u.test(v)&&utf8.encode(v).byteLength<=255
export const validPath=(v:string)=>v==='/'||(v.startsWith('/')&&utf8.encode(v).byteLength<=4096&&v.slice(1).split('/').every(validName))
export const directoryPath=(v:string)=>v.replace(/([^/])\/$/u,'$1')
export const listOnly=(v:string)=>/^\/(proc|sys|dev)(\/|$)/.test(v)
export const canScan=(v:string)=>validPath(v)&&!listOnly(v)
export const protectedPath=(p:string)=>listOnly(p)||/^\/(bin|boot|etc|home|lib|lib32|lib64|media|mnt|opt|root|run|sbin|srv|tmp|usr|var)?$/.test(p)

