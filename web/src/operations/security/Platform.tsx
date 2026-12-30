import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, Layers3, Radar, Settings2 } from 'lucide-react'
import { api, APIError, message, nodePath, nodePost, queries, serverNow } from '../../api'
import { clock } from '../../format'
import { canManage, type Host } from '../../model'
import { Button, Empty, ErrorState, Loading, Modal, Notice, SearchBox, Status } from '../../ui'
import { nodeSearch, useWorkspace } from '../../workspace'
import { ToolHeader, type Target, usePages } from '../shared'
import { type PlaneID, type Probe, failure, levelLabel } from './data'
import { Evidence, ProbeHistory, type View } from './Evidence'
import { FirstProbe, Overview, PlaneTiles } from './Overview'
import './platform.css'

function useProbe(node:Host){
  const key=['remote',node.id,node.revision,'security/probe']
  const request=useRef<AbortController|null>(null)
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [wait,setWait]=useState(0)
  const query=useQuery({
    queryKey:key,
    queryFn:({signal})=>api<Probe>(nodePath(node,'security/probe'),{signal,revision:node.revision}),
    gcTime:0, staleTime:0, refetchOnWindowFocus:true,
    refetchInterval:info=>{
      if(busy||info.state.error)return false
      const state=info.state.data
      if(state?.checking||(!state?.latest&&!state?.reason))return 1500
      return state?.next?Math.max(2000,Math.min(15_000,Date.parse(state.next)-serverNow()+1200)):15_000
    },
  })
  const after=Date.parse(query.data?.manualAfter||'')
  useEffect(()=>setError(''),[query.data?.latest?.at])
  useEffect(()=>{
    if(!after){setWait(0);return}
    const timer=setInterval(update,500)
    function update(){
      const seconds=Math.max(0,Math.ceil((after-serverNow())/1000))
      setWait(seconds)
      if(seconds===0)clearInterval(timer)
    }
    update()
    return ()=>clearInterval(timer)
  },[after])
  useEffect(()=>()=>request.current?.abort(),[])
  async function run(){
    if(request.current||wait)return
    const controller=new AbortController()
    request.current=controller
    setBusy(true);setError('')
    try{
      await queries.cancelQueries({queryKey:key})
      const state=await nodePost<Probe>(node,'security/probe',{},controller.signal)
      if(controller.signal.aborted)return
      await queries.cancelQueries({queryKey:key})
      if(!controller.signal.aborted)queries.setQueryData(key,state)
    }catch(err){
      if(controller.signal.aborted)return
      setError(message(err))
      void query.refetch()
    }finally{
      if(!controller.signal.aborted){
        request.current=null
        setBusy(false)
        void queries.invalidateQueries({queryKey:['hosts']})
      }
    }
  }
  return {query,run,busy,error,wait}
}

function priority(node:Host) {
  if(node.disabled)return 6
  if(!node.security||node.security.stale)return 3
  return {high:0,review:1,unknown:2,clear:4}[node.security.level]
}

function Fleet({node,close}:Target&{close:()=>void}){
  const {hosts,me,go}=useWorkspace()
  const [word,setWord]=useState('')
  const rows=hosts.filter(h=>canManage(me.profile,h.id)&&nodeSearch(h).includes(word.trim().toLowerCase()))
    .sort((a,b)=>priority(a)-priority(b)||(b.security?.high||0)-(a.security?.high||0))
  const {items,reset,pagination}=usePages(rows,8)
  return <Modal title="节点安全态势" wide onClose={close} description="按风险优先级排列。选择节点查看具体线索。">
    <div className="probe-fleet">
      <SearchBox placeholder="搜索节点、地址或分组" value={word} onChange={v=>{setWord(v);reset()}}/>
      {items.length?items.map(h=>{
        const s=h.security
        const current=h.id===node.id
        return <button className="probe-host" key={h.id} aria-current={current||undefined} disabled={h.disabled} onClick={()=>{close();if(!current)go('security',h)}}>
          <span className="min-zero"><b className="truncate">{h.name}</b><Status status={h.state.status}/></span>
          <span className="min-zero"><strong data-level={s&&!s.stale?s.level:'unknown'}>{h.disabled?'已暂停':!s?'暂无结果':s.stale?'已过期':levelLabel[s.level]}</strong>
            <small>{s?'高风险 '+s.high+' · 需关注 '+s.review:'—'}</small></span>
          <time className="mono">{clock(s?.at)}</time>
          <ChevronRight/>
        </button>
      }):<Empty title="无匹配节点"/>}
      {pagination}
    </div>
  </Modal>
}

export default function SecurityPlatform({node}:Target){
  const {query,run,busy,error,wait}=useProbe(node)
  const [fleet,setFleet]=useState(false)
  const [selected,setSelected]=useState<PlaneID>()
  const [source,setSource]=useState({ip:'',key:0})
  const [view,setView]=useState<View>('findings')
  const [anchor,reveal]=useState('')
  useLayoutEffect(()=>{
    // Filters and tabs may resize the results. Move focus after React has
    // mounted the new content, including when it exceeds a phone viewport.
    if(!anchor)return
    const el=document.getElementById(anchor)
    el?.focus({preventScroll:true})
    el?.scrollIntoView({block:'start'})
    reveal('')
  },[anchor])
  const state=query.data
  const data=state?.latest
  const running=busy||!!state?.checking
  const blocked=node.state.status==='blocked'||['credential','host_key','policy'].includes(state?.reason||'')
  const stale=!!state?.stale||query.isError
  const unavailable=query.error instanceof APIError && [401,403,404,409].includes(query.error.status)
  function changeView(next:View){
    setSelected(undefined)
    setSource({ip:'',key:0})
    setView(next)
  }
  function showLogins(ip=''){
    setSelected(undefined)
    setSource(prev=>({ip,key:prev.key+1}))
    setView('logins')
    reveal('probe-findings')
  }
  function select(id:PlaneID){
    setSelected(selected===id?undefined:id)
    setView('findings')
  }
  return <div className="security-platform">
    <ToolHeader node={node} noTerminal>
      <Button icon={Layers3} onClick={()=>setFleet(true)}>节点态势</Button>
      <Button icon={Settings2} onClick={()=>reveal('security-controls')}>防护工具</Button>
      <Button className="probe-run" variant="primary" icon={Radar} busy={running} onClick={run} disabled={!!wait||blocked||unavailable||query.isPending}>
        {running?'探测中':wait?wait+' 秒后可探测':'立即探测'}
      </Button>
    </ToolHeader>
    {fleet&&<Fleet node={node} close={()=>setFleet(false)}/>}
    <div className="stack">
      {error&&<Notice tone="error">{error}</Notice>}
      {query.isPending?<Loading label="正在读取安全评估"/>:unavailable||!state?<ErrorState error={query.error} retry={query.refetch}/>:<>
        {query.isError&&<Notice tone="warning">自动更新已暂停。{message(query.error)} <button className="link" onClick={()=>void query.refetch()}>重试</button></Notice>}
        {state.stale&&<Notice tone="warning">{failure[state.reason||'']||'当前结果已超过两个巡检周期'}。下方保留上次成功的评估，请勿据此判断当前状态。</Notice>}
        {!data?<>
          <FirstProbe state={state} busy={running}/>
          {!!state.history.length&&<section className="card" aria-label="探测历史">
            <div className="probe-views"><h2>探测历史</h2></div>
            <ProbeHistory history={state.history}/>
          </section>}
        </>:<>
          <Overview data={data} state={state} busy={running} stale={stale} onLogins={()=>showLogins()} showCoverage={()=>{changeView('findings');reveal('probe-coverage')}}/>
          <PlaneTiles items={data.planes} selected={selected} select={select} stale={stale}/>
          <Evidence node={node} data={data} history={state.history} view={view} selectView={changeView}
            selected={selected} clear={()=>setSelected(undefined)} openLogins={showLogins} source={source} stale={stale}/>
        </>}
      </>}
      <span className="probe-live" role="status">{running?'正在检查 '+node.name:data&&!stale?node.name+' 的评估已更新于 '+clock(data.at):''}</span>
    </div>
  </div>
}
