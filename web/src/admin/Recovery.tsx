import { useEffect, useState } from 'react'
import { ArrowRight } from 'lucide-react'
import { Button, CopyButton } from '../ui'
export function Recovery({codes,done}:{codes:string[];done:()=>void}){
  const [checked,setChecked]=useState(false)
  useEffect(()=>{
    function block(e:BeforeUnloadEvent){e.preventDefault();e.returnValue=true}
    window.addEventListener('beforeunload',block)
    return ()=>window.removeEventListener('beforeunload',block)
  },[])
  return <section className="form-stack">
    <div className="auth-title">
      <div className="auth-tag"><span/> TWO-FACTOR AUTHENTICATION</div>
      <h1>保存恢复码</h1>
      <p>已生成新恢复码并注销所有会话。每个恢复码仅可使用一次，关闭此页后无法再次查看。</p>
    </div>
    <div className="recovery-codes">{codes.map((code,i)=><div className="inline" key={code}><span className="muted small">{i+1}</span> <code>{code}</code></div>)}</div>
    <div className="row"><span className="muted small">请将恢复码保存在安全的密码管理器中</span><CopyButton text={codes.join('\n')} label="复制恢复码"/></div>
    <label className="check-row"><input type="checkbox" checked={checked} onChange={e=>setChecked(e.target.checked)}/>我已安全保存恢复码</label>
    <Button size="lg" variant="primary" disabled={!checked} onClick={done}>返回登录 <ArrowRight/></Button>
  </section>
}

