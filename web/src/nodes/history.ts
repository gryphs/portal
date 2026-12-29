import { useQuery } from '@tanstack/react-query'
import { api } from '../api'
import type { Host, HostDetails } from '../model'

export function useHostDetails(node:Host){
  return useQuery({
    queryKey:['host',node.id,node.revision],
    queryFn:({signal})=>api<HostDetails>('hosts/'+node.id,{signal}),
    refetchInterval: q=>q.state.data?.state.status==='pending'?2500:20_000,
  })
}

