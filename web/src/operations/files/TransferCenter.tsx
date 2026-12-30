import { useSyncExternalStore } from 'react'
import { ArrowDownToLine, ArrowRightLeft, ArrowUpFromLine, ChevronRight, FolderOpen, List, Minimize2, X } from 'lucide-react'
import { bytes, clock, connection, cx, percent } from '../../format'
import { LiteralPath, Actions, Button, Modal, Notice } from '../../ui'
import { useWorkspace } from '../../workspace'
import { inFlight, jobTitles, targetOf, type Job } from './queue'
import { PartRow } from './Transfer'
import './files.css'

const result={upload:'已上传',download:'已送交浏览器保存',relay:'已复制并通过 SHA-256 核验'}
const icons={upload:ArrowUpFromLine,download:ArrowDownToLine,relay:ArrowRightLeft}
function JobRow({job}:{job:Job}){
  const {transfers}=useWorkspace()
  const Icon=icons[job.kind]
  const current=job.items[job.index]
  const count=job.items.filter(item=>item.done).length
  const success=count===job.items.length
  const total=job.items.reduce((sum,item)=>sum+item.size,0)
  const title=job.items.length>1?job.items[0].name+' 等 '+job.items.length+' 个文件':job.items[0].name
  const nodes=job.node.name+(job.kind==='relay'?' → '+job.target.name:'')
  const label=job.state==='queued'?'排队中':job.state==='running'?
    (current?.fraction===1&&current.status==='正在上传'?'回读核验':(current?.status||'准备中')+(current?.fraction?' '+percent(100*current.fraction):'')):
    success?'已完成':job.items.some(i=>i.uncertain)?'结果待核实':job.reason==='已取消'?'已取消':count?'已完成 '+count+'/'+job.items.length:'未完成'
  return <button type="button" className="transfer-row" onClick={()=>transfers.show(job.id)}>
    <span className="transfer-symbol"><Icon/></span>
    <span className="transfer-path"><b className="truncate" title={title}><LiteralPath value={title}/></b>
      <span className="small muted truncate">{jobTitles[job.kind]} · {nodes}</span></span>
    <span className="transfer-summary">
      <span className={cx('small',success?'positive':inFlight(job)?'blue':'muted')}>{label}</span>
      <span className="small muted">{bytes(total)} · {clock(job.created,false)}</span>
    </span>
    <ChevronRight className="muted"/>
  </button>
}
export default function TransferCenter(){
  const {transfers,hosts,go}=useWorkspace()
  const {view,jobs}=useSyncExternalStore(transfers.subscribe,transfers.get)
  if(!view||!jobs.length)return null
  const job=jobs.find(j=>j.id===view)
  const busy=jobs.filter(inFlight)
  const history=jobs.filter(j=>!inFlight(j)).reverse()
  if(!job)return <Modal title="传输中心" description={busy.length?'还有 '+busy.length+' 个任务。可切换节点，请保持此标签页开启。':'仅保留本标签页最近的传输记录，退出或刷新后清除。'} onClose={transfers.hide} wide>
    <div className="transfer-history">
      {busy.map(j=><JobRow key={j.id} job={j}/>)}
      {history.length>0&&<div className="row">
        <span className="small muted">已结束 · {history.length}</span>
        <Button size="sm" variant="ghost" onClick={transfers.clear}>清除记录</Button>
      </div>}
      {history.map(j=><JobRow key={j.id} job={j}/>)}
    </div>
    <Actions><Button onClick={transfers.hide}>{busy.length?'后台继续':'关闭'}</Button></Actions>
  </Modal>

  const target=targetOf(job)
  const live=hosts.find(h=>h.id===target.id&&h.revision===target.revision&&!h.disabled)
  const success=job.items.filter(item=>item.done).length
  const queued=job.state==='queued'
  const done=!inFlight(job)
  const targetPath=job.kind==='relay'?job.destination:job.path
  return <Modal title={jobTitles[job.kind]} description={<>{target.name} · {connection(target)} · <LiteralPath value={targetPath}/></>} onClose={transfers.hide} className="transfer-modal" wide>
    {job.kind==='relay'&&<div className="transfer-source small muted">来源 · {job.node.name} · {connection(job.node)} · <LiteralPath value={job.entry.path}/></div>}
    <div className="transfer-items">
      {job.items.map((item,index)=><PartRow key={index} item={item} active={job.index===index} result={result[job.kind]}/>)}
    </div>
    {done?<Notice tone={success===job.items.length?'positive':'warning'}>完成 {success} / {job.items.length} 项。{job.items.some(i=>i.uncertain)?
      '目标文件可能已经写入，请先核对目标目录，避免重复提交。':success!==job.items.length&&'若传输曾中断，请刷新后核对远程状态。'}</Notice>:
      <p className="transfer-note" role="status">{queued?'前方还有 '+busy.findIndex(j=>j.id===job.id)+' 个任务。':''}可在后台继续并切换节点。关闭或刷新此浏览器标签页会中止传输。</p>}
    <Actions>
      <Button icon={List} variant="ghost" onClick={()=>transfers.show()}>全部任务</Button>
      <span className="grow"/>
      {done?<>{job.kind!=='download'&&live&&<Button icon={FolderOpen} onClick={()=>{transfers.hide();go('files',live,job.path)}}>打开目标目录</Button>}
        <Button variant="primary" onClick={transfers.hide}>关闭</Button></>:<>
        <Button icon={X} variant="danger" onClick={()=>transfers.cancel(job.id)}>取消传输</Button>
        <Button icon={Minimize2} variant="primary" onClick={transfers.hide}>后台继续</Button>
      </>}
    </Actions>
  </Modal>
}
