export type Role = 'admin' | 'operator' | 'viewer'
export const accountNamePattern = /^[a-z][a-z0-9._-]{1,39}$/
export interface Access {
  role: Role
  hosts: string[]
  allHosts: boolean
  disabled: boolean
  expiresAt?: string
}
export interface Member extends Access {
  id: string
  name: string
  created: string
  lastLogin?: string
  mfa: boolean
  mfaRequired?: boolean
  mustChange: boolean
  revision: number
}
export interface Device {
  id: string
  ip: string
  user: string
  client: string
  created: string
  lastActive: string
}
export interface Session extends Device {
  profile: Member
  csrf: string
  expires: string
  proofExpires: string
  serverTime: string
  hardLimit: string
  version: string
}
export interface Usage {
  total: number
  used: number
  available: number
  percent: number
}
export interface Mount extends Usage { device: string; path: string; canInspect: boolean }
export interface Point {
  at: string
  cpu: number
  memory: number
  disk: number
  rx: number
  tx: number
}
export interface Snapshot extends Point {
  hostname: string
  os: string
  kernel: string
  arch: string
  cores: number
  processor: string
  uptime: number
  load: number[]
  processes: number
  ram: Usage
  swap: Usage
  root: Usage
  mounts: Mount[] | null
  rxTotal: number
  txTotal: number
}
export type Health = 'pending' | 'online' | 'offline' | 'blocked' | 'disabled'
export interface HostState {
  status: Health
  checked?: string
  durationMs: number
  reason?: string
  current?: Snapshot
  trend: number[]
  checking: boolean
}
export interface Endpoint { address: string; user: string; port: number }
export interface KeyInfo { fingerprint: string; type: string }
export interface NodeInfo extends Endpoint {
  id: string
  name: string
  group: string
  tags: string[]
  note: string
  fingerprint: string
  mode: 'key' | 'password'
  created: string
  updated: string
  credentialChanged: string
  loginKey?:KeyInfo
  revision: number
  disabled: boolean
}
export type SecurityLevel = 'high' | 'review' | 'clear' | 'unknown'
export interface SecurityRisk { level: SecurityLevel; high: number; review: number; complete: number; total: number }
export interface SecuritySummary extends SecurityRisk { at: string; stale: boolean }
export interface Host extends NodeInfo { state: HostState; security?: SecuritySummary }
export interface HostDetails { host: NodeInfo; state: HostState; history: Point[] }
export interface AuditEvent {
  seq: number
  at: string
  actor: string
  ip: string
  action: string
  target: string
  result: string
  signature: string
  previous: string
}
export type Page = 'overview' | 'hosts' | 'alerts' | 'detail' | 'terminal' | 'files' | 'disk'
  | 'services' | 'processes' | 'logs' | 'network' | 'security' | 'firewall' | 'members' | 'audit' | 'settings'
export const roleNames: Record<Role, string> = { admin: '管理员', operator: '运维员', viewer: '观察员' }
export const healthNames: Record<Health, string> = {
  pending: '采集中', online: '在线', offline: '离线', blocked: '需检查', disabled: '已暂停',
}
export const reasons: Record<string, string> = {
  host_key: 'SSH 主机指纹发生变化，已暂停自动重试。请通过可信渠道确认后重新配置。',
  policy: '此 IP 不在允许访问的网段内，请检查平台主机上的 SSH 网络策略。',
  credential: 'SSH 认证失败，已暂停自动重试。请重新配置凭据。',
  timeout: '节点响应超时，请检查网络和 SSH 服务。',
  unreachable: '无法连接 SSH 服务，请检查网络、主机和端口。',
  busy: '正在进行的任务较多，请稍后重试。',
  format: '已连接，但未能识别系统资源数据。请检查 Linux 系统工具。',
}
export function canManage(profile: Member, id: string) {
  return !profile.disabled && (profile.role === 'admin' || (profile.role === 'operator' && (profile.allHosts || profile.hosts.includes(id))))
}
