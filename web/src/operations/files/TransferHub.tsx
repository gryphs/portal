import { lazy, Suspense, useSyncExternalStore } from 'react'
import { ArrowDownUp, LoaderCircle } from 'lucide-react'
import { cx } from '../../format'
import { IconButton } from '../../ui'
import { useWorkspace } from '../../workspace'
import { inFlight } from './queue'

const TransferCenter=lazy(()=>import('./TransferCenter'))

export function TransferHub(){
  const {transfers}=useWorkspace()
  const {view}=useSyncExternalStore(transfers.subscribe,transfers.get)
  return view?<Suspense fallback={null}><TransferCenter/></Suspense>:null
}

export function TransferButton(){
  const {transfers}=useWorkspace()
  const {jobs}=useSyncExternalStore(transfers.subscribe,transfers.get)
  if(!jobs.length)return null
  const busy=jobs.some(inFlight)
  return <IconButton label="传输中心" icon={busy?LoaderCircle:ArrowDownUp}
    className={cx('transfer-hub',busy&&'busy')} onClick={()=>transfers.show()}/>
}
