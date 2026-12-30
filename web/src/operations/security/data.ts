import { Boxes, Cpu, Fingerprint, Network, TerminalSquare, type LucideIcon } from 'lucide-react'
import type { SecurityLevel, SecurityRisk } from '../../model'

export const planes = {
  ssh: { label: 'SSH 平面', icon: TerminalSquare },
  service: { label: '服务平面', icon: Boxes },
  system: { label: '系统平面', icon: Cpu },
  identity: { label: '身份平面', icon: Fingerprint },
  network: { label: '网络平面', icon: Network },
} satisfies Record<string, {label: string; icon: LucideIcon}>

export type PlaneID = keyof typeof planes
export const levelLabel: Record<SecurityLevel,string> = {
  high: '高风险', review: '需关注', clear: '未见异常', unknown: '待确认',
}
export const checkNames = {
  logins: 'SSH 认证记录', policy: 'SSH 全局策略', units: '已加载服务', enabled: '自启服务与定时器',
  threads: '线程 CPU', startup: '计划任务与启动脚本', accounts: '本地账号', groups: '关键用户组', permissions: '关键路径权限', listeners: '监听地址',
}
export const coverage = {
  complete: '已检查', partial: '部分可见', missing: '缺少来源', denied: '受限',
  invalid: '读取失败', unverified: '可见性未知', warming: '积累样本',
}
export type Check = {id: keyof typeof checkNames; status: keyof typeof coverage; count: number}
type LoginEvent = { at:string; success:boolean; ip:string; method:string; user?:string }
export interface Finding {
  rule: string
  level: 'high'|'review'
  subject: string
  value?: string
  count?: number
  pid?: number
  unit?: string
  login?: LoginEvent
  cpu?: { tid:number; seconds:number; percent:number }
}
export interface Plane extends SecurityRisk { id: PlaneID; checks: Check[]; findings: Finding[] }
type Attempts = { accepted: number; failed: number }
export interface Activity extends Attempts {
  source: string
  until: string
  minutes: Attempts[]
  events: LoginEvent[]
  sources: (Attempts & { ip:string })[]
}
export interface Assessment extends SecurityRisk { at: string; planes: Plane[]; ssh?: Activity }
export interface Scan extends SecurityRisk {
  at:string
  manual:boolean
  reason?:string
  durationMs:number
  planes?: (SecurityRisk & {id:PlaneID})[]
}
export interface Probe {
  intervalSeconds: number
  checking: boolean
  stale: boolean
  reason?: string
  next?: string
  manualAfter?: string
  latest?: Assessment
  history: Scan[]
}

export const failure: Record<string,string> = {
  pending:'正在等待节点采集', busy:'检查额度已用完，等待下一次调度',
  missing:'节点缺少必要的探测工具', denied:'当前 SSH 身份无权完成探测',
  unreachable:'与节点的连接中断', timeout:'探测超时', format:'节点返回的数据过多或格式异常',
  credential:'SSH 认证失败，已暂停自动重试', host_key:'主机指纹异常，已暂停自动重试', policy:'SSH 出站策略禁止访问该节点',
}

export const checkNotes: Record<Check['id'],string> = {
  logins: '按节点时间回看 15 分钟。优先读取 journal，必要时改读 auth.log 或 secure，最多取末尾 1,001 行，文件限末尾 2 MiB。单个来源失败 5 次提示关注，20 次或连续失败 5 次后成功列为高风险。分散失败满 20 次提示关注，50 次升为高风险。',
  policy: '检查 sshd -T 的 Root 登录、密码认证和空密码选项。特定用户或来源的 Match 规则可能改变实际策略。',
  units: '核对 systemd 中已加载的服务、主程序位置、单元文件位置及部分安全服务的失败状态。可疑服务名与主进程持续高 CPU 同时出现时升为高风险。最多 2,048 个服务。',
  enabled: '检查已启用的 systemd 服务和定时器。首次完整采集建立基线，新增项持续提示 30 分钟。',
  threads: '比较同一启动周期、PID、TID 和启动时刻的 CPU 计数。至少两个连续区间都达到单核 80%，累计满 4 分钟才提示。最多 4,096 个线程。',
  startup: '检查 /etc/crontab、/etc/cron.d 和 /etc/rc.local 中的临时路径及下载后直接执行的特征。限 64 个文件、共 1 MiB，最多返回 128 个命中位置。不会回传命令内容。',
  accounts: '检查 /etc/passwd 中的 UID 0、空口令字段与部分系统账号的 shell。新增可交互账号提示 30 分钟。系统服务账号异常启用 shell 且近 15 分钟成功登录时升为高风险。只检查本地账号。',
  groups: '核对 /etc/group 和 /etc/passwd 中 root、sudo、wheel、docker、lxd 的主组和附加组成员。新增成员提示 30 分钟，同一账号近 15 分钟成功登录 SSH 时升为高风险。实际权限取决于节点授权配置。',
  permissions: '检查 /etc 下账号、授权、SSH、系统服务和启动路径的所有者与模式位。只读元数据，未分析 ACL、继承权限或其他路径。',
  listeners: '从 ss 读取 TCP 和 UDP 监听项，最多 2,048 项。核对非回环的敏感端口，新增的非回环监听提示 30 分钟。实际可达性还取决于路由、防火墙和上游策略。',
}
const coverageNotes: Partial<Record<Check['status'],string>> = {
  partial:'列表达到采集上限，或有条目无法读取或识别。数量仅统计已识别部分。',
  missing:'没有可用的工具或文件，请先核对节点适配条件。',
  denied:'请检查当前 SSH 身份的读取权限和路径类型。',
  invalid:'工具未正常结束或输出不符合预期，请检查节点版本与工具状态。',
  unverified:'没有可核验的 SSH 日志，无法区分无记录和无权限。',
  warming:'样本跨度不足，暂时无法判断是否持续高负载。',
}
export function checkNote(c:Check) {
  return [coverageNotes[c.status],checkNotes[c.id]].filter(Boolean).join(' ')
}

type Rule = [string, string, string]
export function explain({rule,count,value}:Finding):Rule {
  switch(rule) {
    case 'ssh.sequence': return ['多次失败后登录成功','同一来源连续失败 '+count+' 次后成功登录'+(value?' · '+value:''),'先联系账号持有人核对登录时间和来源，再检查会话与认证日志。共享出口可能对应多人。']
    case 'ssh.failures': return ['同一来源频繁认证失败','15 分钟内失败 '+count+' 次','核对来源 IP、自动任务凭据与 Fail2Ban 状态，注意共享出口。']
    case 'ssh.volume': return ['多个来源集中认证失败','15 分钟内共失败 '+count+' 次','对照来源分布和认证日志，排查批量重试或异常登录活动。']
    case 'ssh.rootPassword': return ['Root 使用密码登录','15 分钟内成功 '+count+' 次','确认高权限登录经过授权，并核对来源与时段。']
    case 'ssh.empty': return ['SSH 允许空密码','全局配置允许空密码认证','核对密码认证与账号策略，确认实际匹配的 SSH 规则。']
    case 'ssh.root': return ['允许 Root 直接登录','全局配置中 PermitRootLogin 为 yes','确认管理入口确有需要，核对授权的维护账号和密钥。']
    case 'service.temporary': return ['服务主程序位于临时目录','可执行文件位于 /tmp、/var/tmp 或 /dev/shm','核对服务来源、归属用户及近期部署记录，确认该运行位置是否符合预期。']
    case 'service.fragment': return ['服务定义位于临时目录','systemd 单元文件路径指向临时目录','检查单元文件路径、所有者和安装来源。']
    case 'service.miner': return ['服务主程序名称可疑','文件名命中挖矿或异常进程特征','核对文件来源与实际用途，并结合 CPU 用量判断。仅名称命中不能确认入侵。']
    case 'service.name': return ['可疑的服务或定时器名称',value==='enabled'?'自启项名称命中特征':'运行中的服务名称命中特征','核对单元的安装来源和授权用途。名称相同的正常程序也可能命中。']
    case 'service.failed': return ['安全相关服务失败','systemd 报告 failed 状态','检查服务日志、配置及最近一次变更，确认该服务是否应正常运行。']
    case 'service.added': return ['新增自启动项','近 30 分钟首次观察到启用','核对本次自启变更是否来自预期的软件升级或发布。']
    case 'startup.pipe': return ['启动项下载后直接执行','第 '+count+' 行将下载内容传给 shell','核对计划任务的维护者、来源与变更记录，避免执行内容不明的脚本。']
    case 'startup.temporary': return ['启动项引用临时目录','第 '+count+' 行引用了可变的临时路径','核对文件用途和所有者。清理任务也可能合理地引用临时目录。']
    case 'system.cpu': return ['线程持续占用 CPU','持续 '+count+' 秒 · 最近区间单核 '+value,'对照批处理计划、进程用户及关联服务。进程号可能复用，请先核对启动时间。']
    case 'identity.uid0': return ['额外的 UID 0 账号','非 root 账号具有 UID 0','核实本地账号清单与管理员授权，检查近期身份变更和登录记录。']
    case 'identity.root': return ['Root 账号 UID 异常',value||'','核对本地账号映射和变更记录。']
    case 'identity.empty': return ['账号口令字段为空',value||'','核实账号是否锁定、允许的登录方式及 PAM 策略。空字段本身不能证明可免密登录。']
    case 'identity.shell': return ['系统账号配置了登录 shell',value||'','核对系统账号用途、shell 与登录授权。']
    case 'identity.added': return ['新增可交互账号','近 30 分钟首次观察到登录 shell','核查账号创建、shell 变更与近期授权。']
    case 'identity.group': return ['关键用户组新增成员','近 30 分钟首次观察到属于 '+value+' 组','核查成员变更审批、当前登录和实际授权。组名本身无法确定账号的有效权限。']
    case 'permissions.owner': return ['关键路径属主异常',value||'','确认路径是否应由 root 持有，并对照可信配置清单。']
    case 'permissions.world': return ['关键路径对其他用户可写',value||'','核对所有者和模式位，检查最近的配置变更。']
    case 'permissions.group': return ['关键路径允许组写入',value||'','核实组成员和写权限是否符合预期。']
    case 'permissions.shadow': return ['口令库对其他用户可读',value||'','核对口令库访问策略与变更记录。平台只检查文件属性。']
    case 'network.sensitive': return ['敏感端口监听非回环地址','本机以外的接口可能接收连接','核对实际服务、主机防火墙和上游策略。仅监听地址无法证明公网可达。']
    case 'network.added': return ['新增非回环监听','近 30 分钟首次观察到该监听地址','核实新增服务的部署计划及访问范围。']
    default: return ['待复核线索',rule,'请结合节点日志复核。']
  }
}
