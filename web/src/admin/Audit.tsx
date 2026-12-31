import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, Download, FileClock, History, RefreshCw, Search } from 'lucide-react'
import { Integrity } from './Integrity'
import { api, serverNow } from '../api'
import { AuditExport, type AuditFilter } from './AuditExport'
import { dateTime } from '../format'
import type { AuditEvent } from '../model'
import { Flag, Result } from '../operations/shared'
import { Button, CopyButton, Empty, Heading, IconButton, Modal, SearchBox, Select, TextInput } from '../ui'

const labels:Record<string,string>={
  'platform.start':'平台启动','platform.backup':'加密备份','platform.restore':'恢复备份','platform.rotate-key':'轮换主密钥','platform.stop':'平台停止','session.login':'登录','session.verify':'再次验证','session.logout':'退出登录','session.revoke':'注销会话',
  'auth.password':'密码验证','auth.otp':'动态口令验证','auth.recovery':'使用恢复码','access.denied':'访问受限','audit.verify':'校验审计链','audit.export':'导出审计记录',
  'user.create':'创建成员','user.rename':'修改账号名','user.expiry':'修改访问期限','user.access':'修改权限','user.delete':'删除成员','user.disable':'停用成员','user.password':'修改密码','user.password.local':'本机重设密码','user.recover.local':'本机恢复账号',
  'mfa.policy':'调整两步验证策略','mfa.recovery':'重新生成恢复码','mfa.enable':'开启两步验证','mfa.disable':'关闭两步验证','host.probe':'获取指纹','host.create':'添加节点','host.update':'更新节点','host.rotate':'更换凭据','host.delete':'移除节点',
  'service.update':'受管服务更新','security.probe':'手动安全探测',
  'alert.open':'触发告警','alert.resolve':'结束告警','alert.acknowledge':'确认告警','alert.rules':'修改告警规则','alert.mute':'设置维护静默','alert.unmute':'取消维护静默',
  'snippet.create':'新建个人命令','snippet.update':'编辑个人命令','snippet.delete':'删除个人命令',
  'workspace.save':'保存工作区','workspace.delete':'删除工作区',
  'terminal.open':'打开 SSH 终端','terminal.resume':'恢复 SSH 会话','terminal.close':'关闭 SSH 终端','terminal.disconnect':'单独断开终端','service.start':'启动服务','service.stop':'停止服务','service.restart':'重启服务','service.reload':'重载配置',
  'service.enable':'启用自启','service.disable':'禁用自启','logs.read':'读取日志','disk.usage':'目录分析','disk.large':'查找大文件',
  'file.create':'创建文件','file.edit':'编辑文件','file.read':'读取文本','file.rename':'移动文件','file.mkdir':'新建目录','file.chmod':'修改文件权限','file.delete':'删除文件',
  'file.checksum':'校验文件','file.relay':'跨节点复制','file.download':'下载文件','file.upload':'上传文件','jail.banip':'封禁 IP','jail.unbanip':'解除封禁','jail.maxretry':'调整失败阈值','jail.bantime':'调整封禁时长',
  'firewall.add':'添加入站规则','firewall.remove':'移除入站规则',
}
const results:Record<string,string>={ok:'成功',started:'开始',denied:'拒绝',failed:'失败',uncertain:'结果待核实',partial:'未完全生效'}
const label=(e:AuditEvent)=>labels[e.action]||e.action
type Page={events:AuditEvent[];more:boolean}
function Outcome({value}:{value:string}){
  return <Flag tone={['denied','uncertain','partial'].includes(value)?'warning':value==='failed'?'error':value==='ok'?'success':'info'} dot>{results[value]||value}</Flag>
}
function Detail({event:e,close}:{event:AuditEvent;close:()=>void}){
  return <Modal title={'事件 #'+e.seq} description={e.at} wide onClose={close}>
    <dl className="data-lines">
      <div><dt>操作</dt><dd>{label(e)} · <code>{e.action}</code></dd></div>
      <div><dt>结果</dt><dd><Outcome value={e.result}/></dd></div>
      <div><dt>账号</dt><dd>{e.actor||'—'}</dd></div>
      <div><dt>来源 IP</dt><dd className="mono">{e.ip||'—'}</dd></div>
      <div><dt>目标</dt><dd>{e.target||'—'}</dd></div>
      <div><dt>前一事件签名</dt><dd className="mono small">{e.previous||'—'}</dd></div>
      <div><dt>当前事件签名</dt><dd className="mono small">{e.signature}<CopyButton text={e.signature}/></dd></div>
    </dl>
  </Modal>
}

function dateBoundary(date:string,next=false){
  if(!date)return ''
  const at=new Date(date+'T00:00:00')
  if(next)at.setDate(at.getDate()+1)
  if(!Number.isFinite(at.getTime())||at.getFullYear()>9999)return ''
  return at.toISOString()
}

export default function Audit(){
  const [detail,setDetail]=useState<AuditEvent|null>(null)
  const [text,setText]=useState('')
  const [result,setResult]=useState('')
  const [applied,setApplied]=useState('')
  const [range,setRange]=useState('')
  const [start,setStart]=useState('')
  const [end,setEnd]=useState('')
  const [exporting,setExporting]=useState<{events:AuditEvent[];filter:AuditFilter}|null>(null)
  const [dates,setDates]=useState({from:'',until:''})
  const [cursors,setCursors]=useState<number[]>([])
  const before=cursors.at(-1)||0
  const filter={q:applied,result,...dates}
  const params=new URLSearchParams({before:String(before),limit:'50',...filter})
  const query=useQuery({queryKey:['audit',before,filter],queryFn:({signal})=>api<Page>('audit?'+params,{signal}),gcTime:0})
  const custom=range==='custom'
  const invalid=custom&&!!(start&&end&&start>end)
  const dirty=text.trim()!==applied||custom&&(dateBoundary(start)!==dates.from||dateBoundary(end,true)!==dates.until)
  function apply(v=range){
    if(v==='custom'&&invalid)return
    setDates(v==='custom'?{from:dateBoundary(start),until:dateBoundary(end,true)}:{from:v?new Date(serverNow()-Number(v)*3600_000).toISOString():'',until:''})
    setCursors([]);setApplied(text.trim())
  }
  function refresh(){
    if(range&&!custom)setDates({from:new Date(serverNow()-Number(range)*3600_000).toISOString(),until:''})
    else if(!before)void query.refetch()
    setCursors([])
  }
  return <>
    <Heading title="审计日志" note="查看账号访问、SSH 会话和节点变更">
      <Button icon={RefreshCw} busy={query.isFetching} onClick={refresh}>刷新</Button>
      <Button icon={Download} variant="primary" disabled={!query.data?.events.length||dirty} onClick={()=>query.data&&setExporting({filter,events:query.data.events})}>导出日志</Button>
    </Heading>
    <div className="stack">
      <Integrity onChecked={refresh}/>
      <section className="card">
        <form className="tools-row audit-controls" onSubmit={e=>{e.preventDefault();apply()}}>
          <SearchBox value={text} onChange={v=>{setText(v);if(!v){setCursors([]);setApplied('')}}} placeholder="账号、IP、目标或事件代码"/>
          <Select label="结果" value={result} onChange={v=>{setCursors([]);setResult(v)}} choices={[['','全部结果'],...Object.entries(results)]}/>
          <Select label="审计时间" value={range} onChange={v=>{setRange(v);if(v!=='custom')apply(v)}} choices={[['','全部时间'],['1','近 1 小时'],['24','近 24 小时'],['168','近 7 天'],['720','近 30 天'],['custom','指定日期']]}/>
          {custom&&<div className="audit-period">
            <TextInput type="date" aria-label="开始日期" value={start} max={end||'9999-12-30'} onChange={e=>setStart(e.target.value)}/>
            <span className="muted small">至</span>
            <TextInput type="date" aria-label="结束日期" value={end} max="9999-12-30" min={start} onChange={e=>setEnd(e.target.value)}/>
          </div>}
          <Button type="submit" icon={Search} variant={dirty?'soft':'default'} disabled={invalid}>查询</Button>
          <div className="grow"/>
          <span className="small muted inline"><History/> {invalid?'请检查起止日期':dirty?'点击查询应用更改':custom?'本地日期 · 含首尾两日':'时间倒序 · 每页 50 条'}</span>
        </form>
        <Result query={query}>{data=><>
          {!data.events.length?<Empty icon={FileClock} title="未找到审计记录"/>:<div className="table-wrap">
            <table className="data-table audit-table">
              <thead><tr><th>时间</th><th>执行者</th><th>事件</th><th>目标</th><th>结果</th><th/></tr></thead>
              <tbody>{data.events.map(e=><tr key={e.seq} onClick={()=>setDetail(e)}>
                <td>{dateTime(e.at,true)}<small>#{e.seq}</small></td>
                <td>{e.actor||'—'}<small className="mono">{e.ip||'本机'}</small></td>
                <td>{label(e)}<small className="mono">{e.action}</small></td>
                <td><span className="truncate" title={e.target}>{e.target||'—'}</span></td>
                <td><Outcome value={e.result}/></td>
                <td className="align-right"><IconButton label={'查看事件 '+e.seq} size="sm" icon={ChevronRight} onClick={()=>setDetail(e)}/></td>
              </tr>)}</tbody>
            </table>
          </div>}
          <div className="pagination">
            <span>第 {cursors.length+1} 页 · {data.events.length} 条</span>
            <div className="inline">
              <Button size="sm" disabled={!before} onClick={()=>setCursors(cursors.slice(0,-1))}>较新事件</Button>
              <Button size="sm" disabled={!data.more} onClick={()=>setCursors([...cursors,data.events.at(-1)!.seq])}>更早事件</Button>
            </div>
          </div>
        </>}</Result>
      </section>
      <p className="small muted">审计记录会话的开始和结束，不记录终端输入输出、文件内容或密码。每条事件包含前一条事件的签名。</p>
    </div>
    {exporting&&<AuditExport {...exporting} resultLabel={results[exporting.filter.result]||'全部结果'} close={()=>setExporting(null)}/>}
    {detail&&<Detail event={detail} close={()=>setDetail(null)}/>}
  </>
}

