import { useQuery } from '@tanstack/react-query'
import { api, queries } from '../api'

export type Kind='cpu'|'memory'|'disk'|'offline'|'blocked'
export type Rules={revision:number;cpu:number;memory:number;disk:number;consecutive:number;offline:number}
export type Incident={
  id:string;host:string;revision:number;kind:Kind;at:string;reason?:string
  value:number;threshold:number;checks:number;acknowledged?:string;by?:string;resolved?:string
}
export type Silence={id:string;host:string;revision:number;until:string;by?:string}
type Summary={open:number;pending:number;muted:number;acknowledged:number;degraded:boolean}
export type Report=Summary&{rules:Rules;active:Incident[];recent:Incident[];silences:Silence[];at:string;truncated:boolean}

export const kinds:Record<Kind,string>={cpu:'CPU 使用率高',memory:'内存使用率高',disk:'根分区空间不足',offline:'节点离线',blocked:'SSH 连接受阻'}
export function useAlertSummary(){
  return useQuery({
    queryKey:['alerts','summary'],queryFn:({signal})=>api<Summary>('alerts/summary',{signal}),
    refetchInterval:20_000,staleTime:5000,gcTime:0,
  })
}
export function useAlerts(host:string){
  return useQuery({
    queryKey:['alerts','incidents',host],queryFn:({signal})=>api<Report>('alerts'+(host?'?'+new URLSearchParams({host}):''),{signal}),
    refetchInterval:20_000,staleTime:5000,gcTime:0,
  })
}
export function refreshAlerts(){
  return queries.invalidateQueries({queryKey:['alerts']})
}
