import type { Endpoint } from './model'

export const cx = (...classes: Array<string | false | undefined | null>) => classes.filter(Boolean).join(' ')
export function bytes(value?: number, precision = 1): string {
  if (value == null || !Number.isFinite(value)) return '—'
  if (value < 1024) return Math.round(value) + ' B'
  const i = Math.min(5, Math.floor(Math.log(value) / Math.log(1024)))
  return (value / 1024 ** i).toFixed(precision).replace(/\.0+$/, '') + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'][i]
}
export const percent = (v?: number) => v == null ? '—' : Number(v.toFixed(1)) + '%'
export const address = (node: Endpoint) => (node.address.includes(':') ? '[' + node.address + ']' : node.address) + ':' + node.port
export const connection = (node: Endpoint) => node.user + '@' + address(node)
export function duration(seconds?: number) {
  if (seconds == null) return '—'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor(seconds / 3600) % 24
  const m = Math.floor(seconds / 60) % 60
  return d ? `${d} 天 ${h} 小时` : h ? `${h} 小时 ${m} 分` : m ? m + ' 分钟' : '不足 1 分钟'
}
const numbers = (n: number) => String(n).padStart(2, '0')
export function clock(date?: string, seconds = true) {
  if (!date) return '—'
  const t = new Date(date)
  return numbers(t.getHours()) + ':' + numbers(t.getMinutes()) + (seconds ? ':' + numbers(t.getSeconds()) : '')
}
export function dateTime(date?: string, full = false) {
  if (!date) return '—'
  const t = new Date(date)
  return (full ? t.getFullYear() + '-' : '') + numbers(t.getMonth() + 1) + '-' + numbers(t.getDate()) + ' ' + clock(date, full)
}
export function download(data: Blob, name: string) {
  const url = URL.createObjectURL(data)
  const anchor = document.createElement('a')
  anchor.download = name
  anchor.href = url
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
export function title(page: string) { document.title = page + ' · Portal' }
export const basename = (p: string) => p.split('/').pop() || '/'
export const dirname = (p: string) => p.slice(0, p.lastIndexOf('/')) || '/'
export const join = (p: string, name: string) => (p === '/' ? '' : p) + '/' + name
export function setting(key: string, fallback: string) {
  try { return localStorage.getItem('portal.' + key) || fallback } catch { return fallback }
}
export function remember(key: string, value: string) {
  try { localStorage.setItem('portal.' + key, value) } catch { /* Optional, non-sensitive preferences only. */ }
}
export const platformKey = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘' : 'Ctrl'
