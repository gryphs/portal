import { lazy, Suspense } from 'react'
import { useWorkspace } from '../workspace'
import { Loading } from '../ui'
import { HostWarning } from '../nodes/NodeList'
import type { Target } from './shared'
import './operations.css'

const Files=lazy(()=>import('./files/Files'))
const Disk=lazy(()=>import('./Disk'))
const Services=lazy(()=>import('./Services'))
const Processes=lazy(()=>import('./Processes'))
const Logs=lazy(()=>import('./Logs'))
const Security=lazy(()=>import('./Security'))
const Network=lazy(()=>import('./network/Network'))
const Firewall=lazy(()=>import('./Firewall'))

export default function Operations({node}:Target){
  const {location:{page,target}}=useWorkspace()
  const pages={files:Files,disk:Disk,services:Services,processes:Processes,logs:Logs,network:Network,security:Security,firewall:Firewall}
  const Component=pages[page as keyof typeof pages]
  return <Suspense fallback={<Loading/>}>
    {node.state.reason&&<div className="ops-warning"><HostWarning node={node}/></div>}
    {Component&&<Component key={node.id+'-'+node.revision+'-'+(target||'')} node={node}/>}
  </Suspense>
}

