import { useMemo, useState } from 'react'
import { ChevronDown, Clock3, CopyCheck, Fingerprint, KeyRound, LockKeyhole, RefreshCw, ShieldCheck } from 'lucide-react'
import { serverNow } from '../api'
import { connection, cx, dateTime } from '../format'
import type { Host } from '../model'
import { Button, CopyButton, Empty, IconButton, Modal, Notice, SearchBox, Select } from '../ui'
import { nodeSearch, useWorkspace } from '../workspace'
import './credentials.css'

type Filter='all'|'password'|'reuse'|'age'|'root'|'hostKey'|'unknown'|'blocked'
const modes:[Filter,string][]=[
  ['all','全部节点'],['password','密码认证'],['reuse','登录密钥复用'],['age','达到复核天数'],
  ['root','以 root 登录'],['hostKey','主机指纹重复'],['unknown','缺少登录指纹'],['blocked','连接需检查'],
]
function byKey(hosts:Host[],key:(h:Host)=>string|undefined){
  const groups=new Map<string,Host[]>()
  for(const node of hosts){
    const value=key(node)
    if(!value)continue
    const list=groups.get(value)||[]
    list.push(node)
    groups.set(value,list)
  }
  return groups
}
function inventory(hosts:Host[],days:number){
  const now=serverNow()
  const logins=byKey(hosts,h=>h.loginKey?.fingerprint)
  const servers=byKey(hosts,h=>h.fingerprint)
  return hosts.map(h=>{
    const age=Math.max(0,Math.floor((now-Date.parse(h.credentialChanged))/86400000))
    const reused=(logins.get(h.loginKey?.fingerprint||'')||[]).filter(n=>n.id!==h.id)
    const matching=(servers.get(h.fingerprint)||[]).filter(n=>n.id!==h.id)
    const flags:Record<Filter,boolean>={all:true,password:h.mode==='password',reuse:reused.length>0,age:age>=days,
      root:h.user==='root',hostKey:matching.length>0,unknown:h.mode==='key'&&!h.loginKey,blocked:h.state.status==='blocked'}
    return {h,age,reused,matching,flags}
  }).sort((a,b)=>Number(b.flags.blocked)-Number(a.flags.blocked)||Number(b.flags.reuse)-Number(a.flags.reuse)||b.age-a.age)
}
function Identity({label,value,others}:{label:string;value:string;others:Host[]}){
  return <div className="credential-key">
    <span>{label}</span>
    <div><code>{value}</code><CopyButton text={value} label={'复制'+label}/></div>
    {!!others.length&&<p>同指纹节点 · {others.map(n=>n.name).join('、')}</p>}
  </div>
}

export default function CredentialReport({close}:{close:()=>void}){
  const {hosts,me,edit,refresh,refreshing}=useWorkspace()
  const [filter,setFilter]=useState<Filter>('all')
  const [days,setDays]=useState('90')
  const [keyword,setKeyword]=useState('')
  const [open,setOpen]=useState('')
  const [size,setSize]=useState(25)
  const list=useMemo(()=>inventory(hosts,Number(days)),[hosts,days])
  const needle=keyword.trim().toLowerCase()
  const rows=list.filter(({h,flags})=>flags[filter]&&(!needle||[nodeSearch(h),h.fingerprint,h.loginKey?.fingerprint||''].join(' ').toLowerCase().includes(needle)))
  if(me.profile.role!=='admin')return null
  function select(mode:Filter){
    setFilter(mode);setSize(25);setOpen('')
  }
  return <Modal title="SSH 凭据盘点" description="仅对管理员可见。身份数据来自最近一次保存时的 SSH 认证，不会对节点重新发起登录。" onClose={close} className="credential-report" wide>
    <div className="credential-metrics">
      {modes.slice(0,4).map(([id,label],i)=>{
        const Icon=[ShieldCheck,LockKeyhole,CopyCheck,Clock3][i]
        return <button key={id} type="button" aria-pressed={filter===id} onClick={()=>select(id)}>
          <span><Icon/>{label}</span><b>{list.filter(row=>row.flags[id]).length}</b>
        </button>
      })}
    </div>
    <div className="credential-tools">
      <SearchBox placeholder="搜索节点、用户或指纹" value={keyword} onChange={v=>{setKeyword(v);setSize(25);setOpen('')}}/>
      <Select label="检查项目" value={filter} choices={modes} onChange={id=>select(id as Filter)}/>
      <Select label="复核天数" value={days} choices={['30','90','180','365'].map(v=>[v,v+' 天复核'])} onChange={v=>{setDays(v);select('age')}}/>
      <IconButton busy={refreshing} icon={RefreshCw} label="刷新盘点" onClick={refresh}/>
    </div>
    {filter==='reuse'&&<Notice>同一登录公钥出现在多个节点中。请按职责核对授权范围，必要时为各节点使用独立密钥。</Notice>}
    {filter==='hostKey'&&<Notice>同一服务器的不同登录账号可能共享主机指纹。如果是不同服务器，请独立核实是否复制了主机私钥。</Notice>}
    {filter==='unknown'&&<Notice>早期录入的节点可能未记录登录公钥指纹。下次更换凭据会补录，未参与当前复用统计。</Notice>}
    <div className="credential-list" key={filter}>
      {!rows.length?<Empty icon={Fingerprint} title="没有匹配的节点" note="切换检查项目或修改搜索条件。"/>:
        rows.slice(0,size).map(({h,age,flags,reused,matching})=>{
          const selected=open===h.id
          const Icon=flags.password?LockKeyhole:KeyRound
          return <div key={h.id} className={cx('credential-item',selected&&'open')}>
            <button type="button" aria-label={'检查凭据 '+h.name} aria-expanded={selected} onClick={()=>setOpen(selected?'':h.id)}>
              <span className="credential-method"><Icon/></span>
              <span className="credential-node"><b className="truncate">{h.name}</b>
                <span className="mono truncate">{connection(h)}</span></span>
              <span className="credential-flags">
                {flags.blocked&&<span className="danger">需检查</span>}
                {flags.reuse&&<span className="caution">复用密钥</span>}
                {flags.hostKey&&<span className="caution">重复主机指纹</span>}
                {flags.unknown&&<span>缺少指纹</span>}
                <span>{flags.password?'密码':h.loginKey?.type||'私钥'}</span>
              </span>
              <small className={cx(flags.age&&'caution')}>{Number.isFinite(age)?age+' 天':'—'}</small><ChevronDown/>
            </button>
            {selected&&<div className="credential-body">
              <div className="row"><span>凭据录入于 {dateTime(h.credentialChanged,true)}</span>
                <Button size="sm" icon={RefreshCw} onClick={()=>{close();edit(h,true)}}>更换凭据</Button>
              </div>
              {h.loginKey&&<Identity label="登录公钥指纹" value={h.loginKey.fingerprint} others={reused}/>}
              <Identity label="服务器主机指纹" value={h.fingerprint} others={matching}/>
              {flags.password&&<p>平台不比较密码是否重复。请核对账号使用范围并妥善保管密码。</p>}
            </div>}
          </div>
        })}
      {rows.length>size&&<Button size="sm" variant="ghost" onClick={()=>setSize(s=>s+25)}>再显示 {Math.min(25,rows.length-size)} 个节点</Button>}
    </div>
    <div className="credential-foot">
      <span>匹配 {rows.length} 个节点 · 按平台录入时间计算，复核天数仅用于筛选。</span>
      <Button onClick={close}>关闭</Button>
    </div>
  </Modal>
}
