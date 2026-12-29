import { useWorkspace } from '../workspace'
import Settings from './Settings'
import Members from './Members'
import Audit from './Audit'
import '../operations/operations.css'
import './admin.css'

export default function Administration(){
  const {location:{page}}=useWorkspace()
  if(page==='members')return <Members/>
  if(page==='audit')return <Audit/>
  return <Settings/>
}

