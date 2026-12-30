import { createContext, useCallback, useContext, useEffect, useState, type ButtonHTMLAttributes, type Ref, type InputHTMLAttributes, type ReactNode } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import * as Dropdown from '@radix-ui/react-dropdown-menu'
import * as Tooltip from '@radix-ui/react-tooltip'
import { AlertCircle, Check, ChevronDown, Copy, Eye, EyeOff, LoaderCircle, Search, X, type LucideIcon } from 'lucide-react'
import { toast } from 'sonner'
import { healthNames, type Health } from './model'
import { cx, percent } from './format'
import { message } from './api'

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  ref?: Ref<HTMLButtonElement>
  variant?: 'primary' | 'default' | 'ghost' | 'danger' | 'soft'
  size?: 'sm' | 'md' | 'lg'
  busy?: boolean
  icon?: LucideIcon
}
export function Button({ variant = 'default', size = 'md', busy, icon: Icon, children, className, type = 'button', ...rest }: ButtonProps) {
  return <button type={type} {...rest} className={cx('btn', 'btn-' + variant, 'btn-' + size, className)} disabled={busy || rest.disabled} aria-busy={busy || undefined}>
    {busy ? <LoaderCircle className="spin"/> : Icon && <Icon/>}{children}
  </button>
}
export function Tip({ label, children }: { label: ReactNode; children: ReactNode }) {
  return <Tooltip.Root>
    <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
    <Tooltip.Portal><Tooltip.Content className="tip" sideOffset={7} collisionPadding={8}>{label}</Tooltip.Content></Tooltip.Portal>
  </Tooltip.Root>
}
export function IconButton({ label, icon: Icon, className, ...rest }: ButtonProps & { label: string; icon: LucideIcon }) {
  return <Tip label={label}>
    <Button variant="ghost" className={cx('icon-btn', className)} icon={Icon} aria-label={label} {...rest}/>
  </Tip>
}
export function CopyButton({ text, label = '复制' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  return <IconButton icon={copied ? Check : Copy} label={copied ? '已复制' : label} size="sm" onClick={async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch { toast.error('浏览器不允许写入剪贴板，请手动复制') }
  }}/>
}
// Highlight whitespace at the edges of each component without changing
// textContent, clipboard contents or the path used by an operation.
export function LiteralPath({value}:{value:string}) {
  const parts=value.split(/((?:^|(?<=\/))\s+|\s+(?=\/|$))/u)
  return <bdi dir="ltr" className="literal-path">{parts.map((part,i)=>i%2?
    <mark key={i} title={part.length+' 个首尾空白字符'}>{part}</mark>:part)}</bdi>
}
export function Menu({ trigger, children, align = 'end', className }: { trigger: ReactNode; children: ReactNode; align?: 'start' | 'end'; className?: string }) {
  return <Dropdown.Root modal={false}>
    <Dropdown.Trigger asChild>{trigger}</Dropdown.Trigger>
    <Dropdown.Portal><Dropdown.Content align={align} sideOffset={6} collisionPadding={8} className={cx('dropdown', className)}>
      {children}
    </Dropdown.Content></Dropdown.Portal>
  </Dropdown.Root>
}
export function Item({ icon: Icon, danger, children, onClick, disabled }: { icon?: LucideIcon; danger?: boolean; children: ReactNode; onClick: () => void; disabled?: boolean }) {
  return <Dropdown.Item disabled={disabled} onSelect={onClick} className={cx('dropdown-item', danger && 'danger')}>{Icon && <Icon/>}{children}</Dropdown.Item>
}
export const MenuDivider = () => <Dropdown.Separator className="dropdown-separator"/>

interface ModalProps {
  open?: boolean
  title: ReactNode
  description?: ReactNode
  children: ReactNode
  onClose: () => void
  wide?: boolean
  className?: string
  locked?: boolean
}
export function Modal({ open = true, title, description, children, onClose, wide, className, locked }: ModalProps) {
  return <Dialog.Root open={open} onOpenChange={v => { if (!v && !locked) onClose() }}>
    <Dialog.Portal>
      <Dialog.Overlay className="modal-backdrop"/>
      <Dialog.Content className={cx('modal', wide && 'modal-wide', className)} {...(description ? {} : { "aria-describedby": undefined })}
        onPointerDownOutside={e => { if (locked) e.preventDefault() }}>
        <div className="modal-heading">
          <div className="min-zero"><Dialog.Title>{title}</Dialog.Title>{description && <Dialog.Description>{description}</Dialog.Description>}</div>
          {!locked && className!=="switcher" && <Dialog.Close asChild><Button variant="ghost" size="sm" className="icon-btn" icon={X} aria-label="关闭"/></Dialog.Close>}
        </div>
        {children}
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>
}
export function Actions({ children }: {children: ReactNode}) { return <div className="modal-actions">{children}</div> }
export function Field({ label, hint, children, className }: {label: ReactNode; hint?: ReactNode; children: ReactNode; className?: string}) {
  return <label className={cx('field', className)}><span className="field-name">{label}</span>{children}{hint && <span className="field-hint">{hint}</span>}</label>
}
export function TextInput({ icon: Icon, className, ...props }: InputHTMLAttributes<HTMLInputElement> & {icon?: LucideIcon}) {
  return <span className={cx('text-input', className)}>{Icon && <Icon/>}<input {...props}/></span>
}
export function SecretInput({ icon: Icon, className, ...props }: InputHTMLAttributes<HTMLInputElement> & {icon?: LucideIcon}) {
  const [show, setShow] = useState(false)
  return <span className={cx('text-input', className)}>
    {Icon && <Icon/>}<input {...props} type={show ? 'text' : 'password'} spellCheck={false} autoCapitalize="off"/>
    <button className="input-clear" aria-label={show ? '隐藏密码' : '显示密码'} type="button" onClick={() => setShow(!show)}>{show ? <EyeOff/> : <Eye/>}</button>
  </span>
}
export function SearchBox({ value, onChange, placeholder = '搜索', className }: {value: string; onChange: (v:string) => void; placeholder?: string; className?: string}) {
  return <span className={cx('text-input search-box', className)}><Search/>
    <input value={value} onChange={e => onChange(e.target.value)} placeholder={placeholder} aria-label={placeholder} autoComplete="off"/>
    {value && <button className="input-clear" type="button" aria-label="清空搜索" onClick={() => onChange('')}><X/></button>}
  </span>
}
export function Select({ label, value, onChange, choices, disabled }: {label: string; value: string; onChange: (v:string) => void; choices: Array<[string,string]>; disabled?: boolean}) {
  return <span className="select-wrap">
    <select value={value} aria-label={label} disabled={disabled} onChange={e => onChange(e.target.value)}>
      {choices.map(([id,name]) => <option value={id} key={id}>{name}</option>)}
    </select>
    <ChevronDown/>
  </span>
}
export function Toggle({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v:boolean) => void; label: string; disabled?: boolean }) {
  return <button type="button" role="switch" aria-checked={checked} aria-label={label} className="toggle" onClick={() => onChange(!checked)} disabled={disabled}><span/></button>
}
export function Segments<T extends string>({ value, options, onChange, label }: { value: T; options: [T, ReactNode][]; onChange: (v:T) => void; label: string }) {
  return <div role="group" aria-label={label} className="segments">
    {options.map(([id,name]) => <button key={id} type="button" aria-pressed={id === value} onClick={() => onChange(id)}>{name}</button>)}
  </div>
}
export function Status({ status }: { status: Health }) {
  return <span className={cx('status','status-' + status)}><i/>{healthNames[status]}</span>
}
export function Meter({ value, color, label = true, warning = true }: { value?: number; color?: string; label?: boolean; warning?:boolean }) {
  return <div className="meter" aria-label={percent(value)}>
    <div><i style={{width: Math.min(100, Math.max(value || 0, 0)) + '%', background: warning && (value || 0) >= 90 ? 'var(--red)' : color}}/></div>
    {label && <span>{percent(value)}</span>}
  </div>
}
export function Notice({ children, tone = 'info' }: { children: ReactNode; tone?: 'info' | 'warning' | 'error' | 'positive' }) {
  return <div className={cx('notice',tone)} role={tone === 'error' ? 'alert' : 'note'}><AlertCircle/><div>{children}</div></div>
}
export function Empty({ icon: Icon, title, note, children }: { icon?: LucideIcon; title: string; note?: ReactNode; children?: ReactNode }) {
  return <div className="empty">
    {Icon && <div className="empty-icon"><Icon/></div>}
    <strong>{title}</strong>{note && <p>{note}</p>}{children}
  </div>
}
export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  return <Empty icon={AlertCircle} title="暂时无法加载" note={message(error)}>{retry && <Button onClick={retry}>重试</Button>}</Empty>
}
export function Loading({ label = '正在加载' }: { label?: string }) { return <div className="loading" role="status"><LoaderCircle className="spin"/>{label}</div> }
export function Heading({ title, note, children }: {title: ReactNode; note?: ReactNode; children?: ReactNode}) {
  return <header className="page-heading"><div className="min-zero"><h1>{title}</h1>{note && <div className="subheading">{note}</div>}</div>{children && <div className="actions">{children}</div>}</header>
}
export function CardHeading({ title, children }: {title: ReactNode; children?: ReactNode}) {
  return <div className="card-heading"><h2>{title}</h2>{children && <div className="actions">{children}</div>}</div>
}

interface ConfirmOptions { title: string; description: ReactNode; confirm?: string; danger?: boolean; match?: string }
const ConfirmContext = createContext<(opts: ConfirmOptions) => Promise<boolean>>(async () => false)
export const useConfirm = () => useContext(ConfirmContext)
export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<(ConfirmOptions & { resolve: (value: boolean) => void }) | null>(null)
  const [typed, setTyped] = useState('')
  const ask = useCallback((opts: ConfirmOptions) => new Promise<boolean>(resolve => {
    setTyped('')
    setPending({ ...opts, resolve })
  }), [])
  // Decline abandoned confirmations when another dialog replaces them or
  // a session boundary tears down the entire console.
  useEffect(()=>()=>{pending?.resolve(false)},[pending])
  function end(result: boolean) { pending?.resolve(result); setPending(null) }
  return <ConfirmContext.Provider value={ask}>{children}
    {pending && <Modal title={pending.title} onClose={() => end(false)} className="confirm">
      <div className="confirm-body">{pending.description}</div>
      {pending.match && <Field label={<>输入 <b className="mono">{pending.match}</b> 以确认</>}>
        <TextInput autoComplete="off" value={typed} onChange={e => setTyped(e.target.value)}/>
      </Field>}
      <Actions>
        <Button onClick={() => end(false)}>取消</Button>
        <Button disabled={!!pending.match && typed !== pending.match} onClick={() => end(true)} variant={pending.danger ? 'danger' : 'primary'}>{pending.confirm || '确认'}</Button>
      </Actions>
    </Modal>}
  </ConfirmContext.Provider>
}
