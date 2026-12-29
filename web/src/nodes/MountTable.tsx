import { ArrowRight, HardDrive } from 'lucide-react'
import type { Host, Mount } from '../model'
import { canManage } from '../model'
import { useWorkspace } from '../workspace'
import { bytes } from '../format'
import { Button, CardHeading, Empty, Meter } from '../ui'

export function MountTable({node,mounts,onInspect}:{node:Host;mounts?:Mount[] | null;onInspect?:(path:string)=>void}){
  const {go,me}=useWorkspace()
  const enabled=canManage(me.profile,node.id)&&!node.disabled
  return <section className="card">
    <CardHeading title={<>磁盘分区 <span className="count">{mounts?.length||0}</span></>}>
      <span className="small muted">本地文件系统</span>
    </CardHeading>
    {!mounts?.length?<Empty icon={HardDrive} title="尚未采集到分区信息"/>:<div className="table-wrap">
      <table className="data-table">
        <thead><tr><th>挂载点</th><th>设备</th><th>总容量</th><th>已用</th><th>可用</th><th>使用率</th>{enabled&&<th/>}</tr></thead>
        <tbody>{mounts.map((m,i)=><tr key={m.path+i}>
          <td className="mono">{m.path}</td>
          <td className="mono muted">{m.device}</td>
          <td>{bytes(m.total)}</td><td>{bytes(m.used)}</td><td>{bytes(m.available)}</td>
          <td><Meter value={m.percent} color="var(--aqua)"/></td>
          {enabled&&<td className="align-right"><Button variant="ghost" size="sm" onClick={()=>onInspect?onInspect(m.path):go('disk',node,m.path)}>分析 <ArrowRight/></Button></td>}
        </tr>)}</tbody>
      </table>
    </div>}
  </section>
}

