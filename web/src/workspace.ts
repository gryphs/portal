import { createContext, useContext } from 'react'
import type { DiskSessions } from './operations/diskSession'
import type { Transfers } from './operations/files/queue'
import type { Host, Page, Session } from './model'

export type LocationInfo = { page: Page; id?: string; target?: string; group?:string }
export type TermRequest = { node: Host; side?: 'right' | 'bottom'; id: string }
export interface WorkspaceState {
  transfers: Transfers
  disks: DiskSessions
  me: Session
  hosts: Host[]
  selected?: Host
  location: LocationInfo
  loading: boolean
  hostsError: unknown
  refreshing: boolean
  refresh: () => void
  dashboardGroup?:string
  setDashboardGroup:(value?:string)=>void
  go: (page: Page, host?: Host, target?: string, group?:string) => void
  choose: (host: Host) => void
  connect: (node: Host, side?: TermRequest['side']) => void
  openMany: (nodes: Host[]) => void
  edit: (node?: Host, rotate?: boolean) => void
  removeHost: (node: Host) => void
  pick: (callback?: (node:Host)=>void, activeOnly?: boolean) => void
  logout: () => void
  signedOut: () => void
  showRecovery: (codes:string[])=>void
}
export const Workspace = createContext<WorkspaceState | null>(null)
export const useWorkspace = () => {
  const value = useContext(Workspace)
  if (!value) throw new Error('Workspace unavailable')
  return value
}
export const hostPages: Page[] = ['detail','files','disk','services','processes','logs','network','security','firewall']
export const pageNames: Record<Page,string> = {
  overview: '集群概览', hosts: '节点管理', alerts:'告警中心', detail: '节点概览', terminal: 'SSH 工作台',
  files: '文件管理', disk: '存储分析', services: '系统服务', processes: '进程监控',
  logs: '系统日志', network: '网络拓扑', security: '安全平台', firewall: '防火墙', members: '成员权限',
  audit: '审计日志', settings: '平台设置',
}
export function nodeSearch(h:Host) {
  return [h.name, h.address, h.user, h.group, ...h.tags].join(' ').toLowerCase()
}
