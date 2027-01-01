import { sha256 } from '@noble/hashes/sha2.js'
import type { LoginChallenge } from './loginWork'

// One short-lived worker per challenge. No credentials or network access.
onmessage = ({ data }: MessageEvent<LoginChallenge>) => {
  onmessage = null
  const { challenge, bits, rounds } = data
  const prefix = new TextEncoder().encode(challenge)
  const input = new Uint8Array(prefix.length + 5)
  input.set(prefix)
  const view = new DataView(input.buffer)
  const nonces: number[] = []
  for (let round = 0; round < rounds; round++) {
    input[prefix.length] = round
    for (let nonce = 0; nonce < 2 ** 20; nonce++) {
      view.setUint32(prefix.length + 1, nonce, false)
      const digest = sha256(input)
      if ((digest[0] << 8 | digest[1]) < 2 ** (16 - bits)) {
        nonces.push(nonce)
        break
      }
    }
    if (nonces.length !== round + 1) break
  }
  postMessage(nonces)
}
