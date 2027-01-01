import { argon2id as wasmArgon2id } from 'hash-wasm'
import { argon2id as jsArgon2id } from '@noble/hashes/argon2.js'
import type { LoginChallenge } from './loginWork'

// The Argon2 message is a candidate counter, never a user's password.
// Each accepted digest becomes the salt for the next search.
async function solve(ch: LoginChallenge) {
  const started = performance.now()
  const { challenge, bits, rounds, iterations, memoryKiB } = ch
  let salt: Uint8Array = new TextEncoder().encode(challenge)
  const counter = new Uint8Array(4)
  const view = new DataView(counter.buffer)
  let wasm = typeof WebAssembly !== 'undefined'
  async function hash() {
    if (wasm) {
      try {
        return await wasmArgon2id({
          password: counter, salt, memorySize: memoryKiB, iterations,
          parallelism: 1, hashLength: 32, outputType: 'binary',
        })
      } catch {
        // Compilation can be disabled by browser policy. Keep the same work.
        wasm = false
      }
    }
    return jsArgon2id(counter, salt, { m: memoryKiB, t: iterations, p: 1, dkLen: 32 })
  }

  const nonces: number[] = []
  for (let round = 0; round < rounds; round++) {
    for (let n = 0; n < 4096; n++) {
      view.setUint32(0, n, false)
      const digest = await hash()
      if (digest[0] >>> (8 - bits) === 0) {
        salt = digest
        nonces.push(n)
        break
      }
    }
    if (nonces.length !== round + 1) throw new Error()
  }
  // A fast or lucky search still has to meet the server's minimum age.
  // Sleep for the balance without burning CPU. Terminating cancels both.
  const remaining = Math.ceil(ch.minAgeMS - (performance.now() - started))
  if (remaining > 0) await new Promise(resolve => setTimeout(resolve, remaining))
  return { nonces, wasm }
}

onmessage = ({ data }: MessageEvent<LoginChallenge>) => {
  onmessage = null
  void solve(data).then(result => postMessage(result), () => postMessage(null))
}
