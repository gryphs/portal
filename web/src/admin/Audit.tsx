import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, Download, FileClock, History, RefreshCw, Search, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { api, message, post } from '../api'
import { dateTime, download } from '../format'
import type { AuditEvent } from '../model'
import { Flag, Result } from '../operations/shared'
import { Button, CopyButton, Empty, Heading, IconButton, Modal, Notice, SearchBox, Select } from '../ui'

const labels:Record<string,string>={
  'platform.start':'平台启动','platform.backup':'加密备份','platform.restore':'恢复备份','platform.rotate-key':'轮换主密钥','platform.stop':'平台停止','session.login':'登录','session.verify':'再次验证','session.logout':'退出登录','session.revoke':'注销会话',
  'auth.password':'密码验证','auth.otp':'动态口令验证','auth.recovery':'使用恢复码','access.denied':'访问受限','audit.verify':'校验审计链',
  'user.create':'创建成员','user.expiry':'修改访问期限','user.access':'修改权限','user.delete':'删除成员','user.disable':'停用成员','user.password':'修改密码','user.password.local':'本机重设密码','user.recover.local':'本机恢复账号',
  'mfa.policy':'调整两步验证策略','mfa.recovery':'重新生成恢复码','mfa.enable':'开启两步验证','mfa.disable':'关闭两步验证','host.probe':'获取指纹','host.create':'添加节点','host.update':'更新节点','host.rotate':'更换凭据','host.delete':'移除节点',
  'service.update':'受管服务更新',
  'alert.open':'触发告警','alert.resolve':'结束告警','alert.acknowledge':'确认告警','alert.rules':'修改告警规则','alert.mute':'设置维护静默','alert.unmute':'取消维护静默',
  'snippet.create':'新建个人命令','snippet.update':'编辑个人命令','snippet.delete':'删除个人命令',
  'workspace.save':'保存工作区','workspace.delete':'删除工作区',
  'terminal.open':'打开 SSH 终端','terminal.resume':'恢复 SSH 会话','terminal.close':'关闭 SSH 终端','terminal.disconnect':'单独断开终端','service.start':'启动服务','service.stop':'停止服务','service.restart':'重启服务','service.reload':'重载配置',
  'service.enable':'启用自启','service.disable':'禁用自启','logs.read':'读取日志','disk.usage':'目录分析','disk.large':'查找大文件',
  'file.create':'创建文件','file.edit':'编辑文件','file.read':'读取文本','file.rename':'移动文件','file.mkdir':'新建目录','file.chmod':'修改文件权限','file.delete':'删除文件',
  'file.checksum':'校验文件','file.relay':'跨节点复制','file.download':'下载文件','file.upload':'上传文件','jail.banip':'封禁 IP','jail.unbanip':'解除封禁','jail.maxretry':'调整失败阈值','jail.bantime':'调整封禁时长',
  'firewall.add':'添加入站规则','firewall.remove':'移除入站规则',
}
const results:Record<string,string>={ok:'成功',started:'开始',denied:'拒绝',failed:'失败'}
const label=(e:AuditEvent)=>labels[e.action]||e.action
type Page={events:AuditEvent[];more:boolean}
function Outcome({value}:{value:string}){
  return <Flag tone={value==='denied'?'warning':value==='failed'?'error':value==='ok'?'success':'info'} dot>{results[value]||value}</Flag>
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

export default function Audit(){
  const [detail,setDetail]=useState<AuditEvent|null>(null)
  const [verify,setVerify]=useState(false)
  const [verified,setVerified]=useState('')
  const [text,setText]=useState('')
  const [result,setResult]=useState('')
  const [applied,setApplied]=useState('')
  const [cursors,setCursors]=useState<number[]>([])
  const before=cursors.at(-1)||0
  const params=new URLSearchParams({before:String(before),limit:'50',q:applied,result})
  const query=useQuery({queryKey:['audit',before,applied,result],queryFn:({signal})=>api<Page>('audit?'+params,{signal}),gcTime:0})
  async function check(){
    if(verify)return
    setVerify(true);setVerified('')
    try{
      await post('audit/verify')
      setVerified(dateTime(new Date().toISOString(),true))
      setCursors([])
      if(!before)void query.refetch()
    }catch(err){toast.error(message(err))}finally{setVerify(false)}
  }
  function exportRows(){
    if(!query.data?.events.length)return
    const json=JSON.stringify(query.data.events,null,2)
    download(new Blob([json],{type:'application/json'}),'portal-audit-'+query.data.events[0].seq+'.json')
  }
  return <>
    <Heading title="审计日志" note="查看账号访问、SSH 会话和节点变更">
      <Button icon={RefreshCw} busy={query.isFetching} onClick={()=>{if(!before)void query.refetch();setCursors([])}}>刷新</Button>
      <Button icon={Download} disabled={!query.data?.events.length} onClick={exportRows}>导出本页</Button>
      <Button icon={ShieldCheck} busy={verify} onClick={check} variant="primary">校验完整性</Button>
    </Heading>
    <div className="stack">
      {verified&&<Notice tone="positive">最近一次校验于 {verified} 通过，保留的事件序列、签名和链头一致。</Notice>}
      <section className="card">
        <form className="tools-row audit-controls" onSubmit={e=>{e.preventDefault();setCursors([]);setApplied(text.trim())}}>
          <SearchBox value={text} onChange={v=>{setText(v);if(!v){setCursors([]);setApplied('')}}} placeholder="账号、IP、目标或事件代码"/>
          <Select label="结果" value={result} onChange={v=>{setCursors([]);setResult(v)}} choices={[['','全部结果'],...Object.entries(results)]}/>
          <Button type="submit" icon={Search}>查询</Button>
          <div className="grow"/>
          <span className="small muted inline"><History/> 时间倒序 · 每页 50 条</span>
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
    {detail&&<Detail event={detail} close={()=>setDetail(null)}/>}
  </>
}

