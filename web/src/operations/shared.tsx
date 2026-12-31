import { useState, type ReactNode } from 'react'
import { useQuery, type UseQueryResult } from '@tanstack/react-query'
import { RefreshCw, SquareTerminal } from 'lucide-react'
import { api, nodePath } from '../api'
import { clock, cx } from '../format'
import type { Host, Page } from '../model'
import { pageNames, useWorkspace } from '../workspace'
import { Button, ErrorState, Heading, Loading, Status } from '../ui'

export type Target={node:Host}
export function useRemote<T>(node:Host,feature:string,refreshMs?:number){
  return useQuery({
    queryKey:['remote',node.id,node.revision,feature],
    queryFn:({signal})=>api<T>(nodePath(node,feature),{signal,revision:node.revision}),
    staleTime:0,gcTime:0,refetchOnReconnect:false,
    refetchInterval:info=>info.state.error||!refreshMs?false:refreshMs,
  })
}

export function ToolHeader({node,page,query,children,noTerminal,refreshLabel='刷新'}:{node:Host;page?:Page;query?:Pick<UseQueryResult,'dataUpdatedAt'|'isFetching'|'refetch'>;children?:ReactNode;noTerminal?:boolean;refreshLabel?:string}){
  const {location,connect,go}=useWorkspace()
  return <Heading title={pageNames[page||location.page]} note={<span className="target-line">
    <Status status={node.state.status}/><button className="target-name truncate" onClick={()=>go('detail',node)}>{node.name}</button>
    <span className="mono truncate">{node.address}</span>{!!query?.dataUpdatedAt&&<span className="hide-mobile">· 更新于 {clock(new Date(query.dataUpdatedAt).toISOString())}</span>}
  </span>}>
    {children}
    {query&&<Button busy={query.isFetching} icon={RefreshCw} onClick={()=>void query.refetch()}>{refreshLabel}</Button>}
    {!noTerminal&&<Button variant="primary" icon={SquareTerminal} onClick={()=>connect(node)}>终端</Button>}
  </Heading>
}

export function Result<T>({query,children}:{query:UseQueryResult<T>;children:(data:T)=>ReactNode}){
  if(query.isPending)return <Loading label="正在读取节点数据"/>
  if(query.isError)return <ErrorState error={query.error} retry={query.refetch}/>
  return children(query.data)
}

export function usePages<T>(rows:T[],size=20){
  const [offset,setOffset]=useState(0)
  const index=Math.max(0,Math.min(offset,Math.ceil(rows.length/size)-1))
  const start=index*size
  return {
    items: rows.slice(start,start+size),reset:()=>setOffset(0),
    pagination:rows.length>size?<div className="pagination">
      <span>{start+1}–{Math.min(rows.length,start+size)} / {rows.length} 条</span>
      <div className="inline">
        <Button size="sm" onClick={()=>setOffset(index-1)} disabled={index===0}>上一页</Button>
        <Button size="sm" onClick={()=>setOffset(index+1)} disabled={start+size>=rows.length}>下一页</Button>
      </div>
    </div>:null,
  }
}

export function Flag({children,tone='neutral',dot=false}:{children:ReactNode;tone?:'success'|'error'|'warning'|'info'|'neutral';dot?:boolean}){
  return <span className={cx('flag','flag-'+tone)}>{dot&&<i className="dot"/>}{children}</span>
}

