import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Focus, Power, RefreshCw, SquareTerminal, Wifi } from 'lucide-react'
import { toast } from 'sonner'
import { api, message, remove } from '../api'
import { cx, dateTime, duration } from '../format'
import { Button, CardHeading, Empty, ErrorState, IconButton, Loading, SearchBox, Segments, useConfirm } from '../ui'
import { useWorkspace } from '../workspace'
import './live.css'

interface TerminalInfo {
  id:string; account:string; ip:string; hostID:string; host:string; target:string
  started:string; detachedUntil?:string; connected:boolean; current:boolean; latencyMs:number; cols:number; rows:number
}

export function LiveTerminals({switchTo}:{switchTo?:(id:string)=>void}){
  const {me}=useWorkspace()
  const [scope,setScope]=useState<'all'|'mine'>(switchTo?'mine':'all')
  const [word,setWord]=useState('')
  const [busy,setBusy]=useState('')
  const confirm=useConfirm()
  const query=useQuery({queryKey:['terminals'],queryFn:({signal})=>api<TerminalInfo[]>('terminals',{signal}),
    refetchInterval:10_000,gcTime:0,staleTime:0})
  const list=(query.data||[]).filter(t=>(scope==='all'||t.account===me.user)&&
    [t.account,t.host,t.ip,t.target,t.id].some(value=>value.toLowerCase().includes(word.trim().toLowerCase())))
  async function disconnect(t:TerminalInfo){
    if(!await confirm({title:'断开这条 SSH 连接？',description:<>
      <p><b>{t.account}</b> 从 <code>{t.ip}</code> 连接至 <b>{t.host}</b>。</p>
      <p className="target-command mono">{t.target} · {t.id.slice(0,8)}</p>
      对应终端未保存的工作可能丢失。其他终端和网页登录会话会保留。
    </>,confirm:'断开终端',danger:true}))return
    setBusy(t.id)
    try{
      await remove('terminals/'+t.id)
      toast.success('已请求断开终端')
      await query.refetch()
    }catch(error){toast.error(message(error))}
    finally{setBusy('')}
  }
  return <section className={cx('live-terminals',!switchTo&&'card')}>
    <CardHeading title={<>在线终端 <span className="count">{list.length}</span></>}>
      {me.profile.role==='admin'&&<Segments label="终端范围" value={scope} onChange={setScope} options={[['mine','我的终端'],['all','所有成员']]}/>}
      <IconButton icon={RefreshCw} label="刷新终端清单" busy={query.isFetching} onClick={()=>void query.refetch()}/>
    </CardHeading>
    {(!!query.data?.length||word)&&<div className="live-filter row">
      <SearchBox placeholder="搜索节点、账号或 IP" value={word} onChange={setWord}/>
      <span className="small muted">每 10 秒刷新</span>
    </div>}
    {query.isPending?<Loading/>:query.error?<ErrorState error={query.error} retry={query.refetch}/>:
      !list.length?<Empty icon={SquareTerminal} title={word?'没有匹配的终端':'当前没有在线终端'}/>:
      <div className="live-rows">
        {list.map(t=><article key={t.id} className="live-row">
          <div className="min-zero">
            <div className="live-summary"><i className={cx('dot',t.detachedUntil?'warning':t.connected?'positive':'muted')}/><b className="truncate">{t.host}</b>
              <span className="mono">{t.id.slice(0,8)}</span>
              {t.current&&<small>本次登录</small>}
            </div>
            <code className="truncate">{t.target}</code>
          </div>
          <div className="min-zero">
            <div className="live-account"><b className="truncate">{t.account}</b><span className="mono truncate">{t.ip}</span></div>
            <span className="muted small" title={dateTime(t.started,true)}>{dateTime(t.started)} · {duration(Math.max(0,(query.dataUpdatedAt-Date.parse(t.started))/1000))}</span>
          </div>
          <div className="live-measure">
            <span className="mono">{t.cols} × {t.rows}</span>
            <span className="inline small muted" title="浏览器到平台的 WSS 往返延迟">
              <Wifi/>{t.detachedUntil?'断线保护中':!t.connected?'连接中':t.latencyMs?t.latencyMs+' ms':'等待心跳'}
            </span>
          </div>
          <div className="right-actions">
            {switchTo&&t.current&&<IconButton icon={Focus} label={'定位终端 '+t.id.slice(0,8)} onClick={()=>switchTo(t.id)}/>}
            <Button icon={Power} size="sm" variant="ghost" className="disconnect" aria-label={'断开 '+t.host+' '+t.id.slice(0,8)}
              onClick={()=>void disconnect(t)} busy={busy===t.id} disabled={!!busy}>断开</Button>
          </div>
        </article>)}
      </div>}
  </section>
}
