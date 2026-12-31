import { useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Ellipsis, Eye, KeyRound, Pencil, RefreshCw, ShieldCheck, SquareTerminal, Trash2, UserPlus, UserRoundPen, UsersRound } from 'lucide-react'
import { toast } from 'sonner'
import { api, message, post, put, remove, serverNow } from '../api'
import { address, cx, dateTime } from '../format'
import { PolicyCard } from './Policy'
import { RenameAccount } from './RenameAccount'
import { accountNamePattern, roleNames, type Member, type Role } from '../model'
import { Flag, Result, usePages } from '../operations/shared'
import { Actions, Button, CardHeading, Empty, Field, Heading, Item, Menu, MenuDivider, Modal, Notice, SearchBox, SecretInput, Select, TextInput, Toggle, useConfirm } from '../ui'
import { nodeSearch, useWorkspace } from '../workspace'

const descriptions:Record<Role,string>={
  viewer:'只读节点和资源概览。无法访问终端、文件、日志和系统配置。',
  operator:'可通过已保存的 SSH 用户在授权节点上操作终端、文件与系统配置。如果使用 root 凭据，即获得该节点的 root 权限。',
  admin:'可运维全部现有和未来节点，管理成员、凭据、会话和审计。请仅授予可信管理员。',
}
const terms:[string,string][]=[['','长期有效'],['1','1 小时'],['8','8 小时'],['24','24 小时'],['168','7 天'],['custom','指定时间']]
const zone=new Intl.DateTimeFormat().resolvedOptions().timeZone
function localTime(value?:string){
  if(!value)return ''
  return dateTime(value,true).replace(' ','T').slice(0,16)
}
function preset(hours:string){
  return new Date(Math.floor(serverNow()/1000)*1000+Number(hours)*3600_000).toISOString()
}

const roles:Role[]=['viewer','operator','admin']
function Scope({all,setAll,selected,setSelected}:{all:boolean;setAll:(v:boolean)=>void;selected:string[];setSelected:(v:string[])=>void}){
  const {hosts}=useWorkspace()
  const [filter,setFilter]=useState('')
  const list=useMemo(()=>hosts.filter(h=>nodeSearch(h).includes(filter.trim().toLowerCase())),[hosts,filter])
  const {items,reset,pagination}=usePages(list,35)
  return <div className="scope">
    <div className="row"><label className="check-row">
      <input type="checkbox" checked={all} onChange={e=>setAll(e.target.checked)}/>允许访问全部节点（含未来新增）
    </label></div>
    {!all&&<>
      <div className="row scope-top">
        <SearchBox placeholder="按节点或分组搜索" value={filter} onChange={v=>{setFilter(v);reset()}}/>
        <span className="small muted">已选 {selected.length} 个</span>
      </div>
      <div className="scope-choices">
        {items.length?items.map(h=><label key={h.id}>
          <input type="checkbox" checked={selected.includes(h.id)} onChange={e=>setSelected(e.target.checked?[...selected,h.id]:selected.filter(id=>id!==h.id))}/>
          <b className="truncate">{h.name}</b>
          <span className="truncate muted">{h.group}</span>
          <span className="mono truncate">{address(h)}</span>
        </label>):<div className="small muted">暂无匹配节点</div>}
      </div>
      {pagination}
      {!selected.length&&<p className="small muted">未选中任何节点，成员登录后将无法查看节点。</p>}
    </>}
  </div>
}

function EditMember({existing,close,saved}:{existing?:Member;close:()=>void;saved:()=>void}){
  const {hosts}=useWorkspace()
  const [name,setName]=useState(existing?.name||'')
  const [disabled,setDisabled]=useState(existing?.disabled||false)
  const [role,setRole]=useState<Role>(existing?.role||'viewer')
  const [all,setAll]=useState(!!existing?.allHosts&&existing.role!=='admin')
  const [selected,setSelected]=useState<string[]>(()=>(existing?.hosts||[]).filter(id=>hosts.some(h=>h.id===id)))
  const [term,setTerm]=useState(existing?.expiresAt?'original':'')
  const [custom,setCustom]=useState(()=>localTime(existing?.expiresAt))
  const [password,setPassword]=useState('')
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const confirm=useConfirm()
  const admin=role==='admin'
  const expiresAt=admin||!term?undefined:term==='original'?existing?.expiresAt:
    term==='custom'?(Number.isFinite(Date.parse(custom))?new Date(custom).toISOString():undefined):preset(term)
  const clearExpiry=!!existing?.expiresAt&&!expiresAt
  async function submit(){
    if(busy)return
    if(!admin&&term&&term!=='original'&&(!expiresAt||Date.parse(expiresAt)<=serverNow()||(term==='custom'&&localTime(expiresAt)!==custom))){
      setError('请选择有效的未来时间，检查本机时区与夏令时切换。')
      return
    }
    if(!admin&&clearExpiry&&!await confirm({
      title:'改为长期访问？',description:<><strong>{name}</strong> 原定于 {dateTime(existing?.expiresAt,true)} 到期的访问权限将长期有效。</>,
      confirm:'取消访问期限',danger:true,
    }))return
    if(admin&&(!existing||existing.role!=='admin'||existing.disabled&&!disabled)&&!await confirm({
      title:'授予管理员权限？',description:<><strong>{name}</strong> 将长期管理全部节点、账号与访问权限。{clearExpiry&&'原有访问期限将取消。'}</>,danger:true,match:name,confirm:'授予权限',
    }))return
    const input={role,allHosts:all||admin,hosts:all||admin?[]:selected,disabled,expiresAt}
    setBusy(true);setError('')
    try{
      if(existing)await put('members/'+existing.id,{...input,clearExpiry,revision:existing.revision})
      else await post('members',{...input,name,password})
      toast.success(existing?'已更新 '+name+' 的权限':'已创建成员 '+name)
      saved()
    }catch(err){setError(message(err))}finally{setBusy(false)}
  }
  return <Modal title={existing?'编辑成员权限':'添加成员'} description={existing?'保存权限修改后，该成员的登录及关联 SSH 会话将结束。':'为成员设置临时密码，首次登录必须修改。请通过安全渠道交付。'} onClose={close} locked={busy} wide>
    <form onSubmit={e=>{e.preventDefault();void submit()}}>
      <div className="form-stack">
        <div className={cx(!existing&&'form-columns')}>
          <Field label="账号" hint={!existing?'小写字母开头，允许字母、数字、点、横线和下划线。':undefined}>
            <TextInput autoFocus={!existing} autoComplete="off" autoCapitalize="none" spellCheck={false} required readOnly={!!existing} maxLength={40} minLength={2}
              value={name} onChange={e=>setName(e.target.value.toLowerCase())} placeholder="2–40 个字符"/>
          </Field>
          {!existing&&<Field label="临时密码" hint="至少 15 个字符"><SecretInput required icon={KeyRound} value={password} autoComplete="new-password" minLength={15} onChange={e=>setPassword(e.target.value)}/></Field>}
        </div>
        <div className="role-picker" role="group" aria-label="角色">
          {roles.map(r=>{
            const Icon=r==='admin'?ShieldCheck:r==='operator'?SquareTerminal:Eye
            return <button key={r} type="button" onClick={()=>setRole(r)} aria-pressed={role===r}><Icon/>{roleNames[r]}</button>
          })}
        </div>
        <Notice tone={role==='viewer'?'info':'warning'}>{descriptions[role]}</Notice>
        {!admin&&<div className="grant-time">
          <div className="grant-picker">
            <Field label="访问期限">
              <Select label="访问期限" value={term} onChange={v=>{setTerm(v);setError('')}} choices={existing?.expiresAt?[['original','保留原期限'],...terms]:terms}/>
            </Field>
            {term==='custom'?<Field label={'截止时间 · '+zone}>
              <TextInput type="datetime-local" value={custom} required min={localTime(new Date(serverNow()).toISOString())} max="9999-12-31T23:59" onChange={e=>setCustom(e.target.value)}/>
            </Field>:<div className="grant-timing">
              {!!expiresAt&&<strong>{Date.parse(expiresAt)<=serverNow()?'已过期':'截止至'} {dateTime(expiresAt,true)}</strong>}
              <span>{expiresAt?'到期自动注销，并断开 SSH 会话。':clearExpiry?'保存后取消原有访问期限。':'可为临时协作设置自动到期时间。'}</span>
            </div>}
          </div>
          {term==='custom'&&<p className="field-hint">按本机时区选择，到期自动注销并断开 SSH 会话。{expiresAt&&'对应 UTC '+expiresAt.slice(0,16).replace('T',' ')}</p>}
        </div>}
        {!admin&&<Scope all={all} setAll={setAll} selected={selected} setSelected={setSelected}/>}
        <div className="row"><span className="small">允许此账号登录</span><Toggle label="允许登录" checked={!disabled} onChange={v=>setDisabled(!v)}/></div>
        {error&&<Notice tone="error">{error}</Notice>}
      </div>
      <Actions>
        <Button onClick={close} disabled={busy}>取消</Button>
        <Button type="submit" variant="primary" busy={busy} disabled={!accountNamePattern.test(name)}>{existing?'保存权限':'创建成员'}</Button>
      </Actions>
    </form>
  </Modal>
}

export default function Members(){
  const {me,hosts,loading,hostsError}=useWorkspace()
  const query=useQuery({queryKey:['members'],queryFn:({signal})=>api<Member[]>('members',{signal}),gcTime:0})
  const [now,setNow]=useState(serverNow)
  useEffect(()=>{
    const update=()=>setNow(serverNow())
    update()
    const timer=setInterval(update,10_000)
    return ()=>clearInterval(timer)
  },[query.data])
  const [dialog,setDialog]=useState<{kind:'edit';member?:Member}|{kind:'rename';member:Member}|null>(null)
  const close=()=>setDialog(null)
  const [q,setQ]=useState('')
  const [role,setRole]=useState('')
  const [pending,setPending]=useState('')
  const confirm=useConfirm()
  const rows=(query.data||[]).filter(m=>m.name.includes(q.trim().toLowerCase())&&(!role||m.role===role))
  const {items,pagination,reset}=usePages(rows)
  async function erase(member:Member){
    if(!await confirm({title:'删除平台成员？',description:<>移除 <strong>{member.name}</strong> 的平台账号，立即结束其登录和终端会话。已有审计记录保留。</>,match:member.name,confirm:'删除成员',danger:true}))return
    setPending(member.id)
    try{
      await remove('members/'+member.id,{revision:member.revision})
      toast.success('已删除成员 '+member.name)
      void query.refetch()
    }catch(err){toast.error(message(err))}finally{setPending('')}
  }
  return <>
    <Heading title="成员权限" note="按角色、节点和期限控制访问范围">
      <Button icon={RefreshCw} onClick={()=>query.refetch()} busy={query.isFetching}>刷新</Button>
      <Button icon={UserPlus} variant="primary" disabled={loading||!!hostsError} onClick={()=>setDialog({kind:'edit'})}>添加成员</Button>
    </Heading>
    <div className="stack">
      <PolicyCard members={query.data}/>
      {hostsError!=null&&<Notice tone="warning">节点列表加载失败，暂时无法调整授权范围。</Notice>}
      <section className="card">
        <CardHeading title={<>平台成员 <span className="count">{query.data?.length||0}</span></>}>
          <SearchBox placeholder="搜索账号" value={q} onChange={v=>{setQ(v);reset()}}/>
          <Select label="按角色筛选" value={role} onChange={v=>{setRole(v);reset()}} choices={[['','全部角色'],...roles.map((r):[string,string]=>[r,roleNames[r]])]}/>
        </CardHeading>
        <Result query={query}>{()=>!items.length?<Empty icon={UsersRound} title="没有匹配的成员"/>:<>
          <div className="table-wrap">
            <table className="data-table member-table">
              <thead><tr><th>账号</th><th>角色</th><th>可见节点</th><th>两步验证</th><th>状态</th><th>最近登录</th><th className="align-right">操作</th></tr></thead>
              <tbody>{items.map(m=><tr key={m.id}>
                <td><span className="inline"><span className="avatar">{m.name[0].toUpperCase()}</span><strong>{m.name}</strong>{m.id===me.profile.id&&<span className="label-chip">自己</span>}</span></td>
                <td>{roleNames[m.role]}</td>
                <td>{m.allHosts?'全部节点':hosts.filter(h=>m.hosts.includes(h.id)).length+' 个节点'}</td>
                <td>{m.mfa?<span className="inline positive"><ShieldCheck/>已启用</span>:m.mfaRequired?<Flag tone="warning">待绑定</Flag>:<span className="muted">未启用</span>}</td>
                <td>{m.disabled?<Flag>已停用</Flag>:m.expiresAt&&Date.parse(m.expiresAt)<=now?<Flag tone="error">已过期</Flag>:m.mustChange?<Flag tone="warning">待改密</Flag>:<Flag tone="success" dot>正常</Flag>}
                {m.expiresAt&&<time className="member-expiry" dateTime={m.expiresAt} title={zone}>至 {dateTime(m.expiresAt,true)}</time>}</td>
                <td className="muted">{m.lastLogin?dateTime(m.lastLogin):'尚未登录'}</td>
                <td className="align-right">{m.id!==me.profile.id?<Menu trigger={<Button variant="ghost" className="icon-btn" size="sm" busy={pending===m.id} icon={Ellipsis} aria-label={m.name+' 更多操作'}/>}>
                  <Item icon={Pencil} onClick={()=>setDialog({kind:'edit',member:m})} disabled={loading||!!hostsError}>编辑权限</Item>
                  <Item icon={UserRoundPen} onClick={()=>setDialog({kind:'rename',member:m})}>修改账号名</Item>
                  <MenuDivider/>
                  <Item danger icon={Trash2} onClick={()=>erase(m)}>删除成员</Item>
                </Menu>:<span className="muted">—</span>}</td>
              </tr>)}</tbody>
            </table>
          </div>
          {pagination}
        </>}</Result>
      </section>
      <div className="role-intro">{roles.map(r=><article key={r} className="card card-body"><h3>{roleNames[r]}</h3><p>{descriptions[r]}</p></article>)}</div>
    </div>
    {dialog?.kind==='edit'&&<EditMember existing={dialog.member} close={close} saved={()=>{close();void query.refetch()}}/>}
    {dialog?.kind==='rename'&&<RenameAccount account={dialog.member} close={close} saved={()=>{void query.refetch()}}/>}
  </>
}

