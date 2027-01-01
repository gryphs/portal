import { useEffect, useRef } from 'react'
import { APIError, post } from './api'

const ttlSeconds = 120
const timeoutMS = 45_000

export interface LoginChallenge {
  challenge: string
  ttlSeconds: number
  algorithm: string
  minAgeMS: number
  iterations: number
  memoryKiB: number
  rounds: number
  bits: number
}

async function solve(signal: AbortSignal) {
  const ch = await post<LoginChallenge>('login/challenge', {}, { quiet: true, verify: false, signal })
  signal.throwIfAborted()
  if (!ch || typeof ch.challenge !== 'string' || !/^[\w-]{75}$/.test(ch.challenge) ||
      ch.algorithm !== 'argon2id-chain-v1' || ch.minAgeMS !== 3500 ||
      ch.memoryKiB !== 1024 || ch.iterations !== 1 || ch.rounds !== 20 || ch.bits !== 6 || ch.ttlSeconds !== ttlSeconds) {
    throw new APIError('login_challenge', '无法识别登录安全验证，请刷新页面重试')
  }

  const worker = new Worker(new URL('./login.worker.ts', import.meta.url), { type: 'module', name: 'Portal login' })
  try {
    const nonces = await new Promise<number[]>((resolve, reject) => {
      signal.addEventListener('abort', () => reject(), { once: true })
      worker.onerror = worker.onmessageerror = () => reject()
      worker.onmessage = ({ data }) => {
        const values = data?.nonces
        if (Array.isArray(values) && values.length === ch.rounds && values.every(Number.isSafeInteger)) resolve(values)
        else reject()
      }
      worker.postMessage(ch)
    })
    return { challenge: ch.challenge, nonces }
  } finally {
    worker.terminate()
  }
}

function start() {
  const controller = new AbortController()
  const cancel = () => controller.abort()
  const timeout = setTimeout(cancel, timeoutMS)
  const result = solve(controller.signal).catch(err => {
    if (controller.signal.aborted) throw new Error('登录安全验证超时，请重试')
    if (err instanceof APIError) throw err
    throw new Error('登录安全验证未完成，请检查浏览器是否允许 Web Worker 后重试')
  }).finally(() => clearTimeout(timeout))
  // Leave time for the login request and avoid depending on the server clock.
  return { result, cancel, expires: Date.now() + ttlSeconds * 1000 - 15_000 }
}

// Start on input focus, never poll an idle tab. Autofill and immediate
// submission can join the same job. Each attempt takes its proof only once.
export function useLoginWork() {
  const current = useRef<ReturnType<typeof start> | null>(null)
  useEffect(() => () => {
    current.current?.cancel()
    current.current = null
  }, [])

  function prepare() {
    if (!current.current || Date.now() >= current.current.expires) {
      current.current?.cancel()
      const job = start()
      current.current = job
      void job.result.catch(() => {
        if (current.current === job) current.current = null
      })
    }
    return current.current
  }

  async function take() {
    const job = prepare()
    try { return await job.result }
    finally { if (current.current === job) current.current = null }
  }
  return { prepare, take }
}
