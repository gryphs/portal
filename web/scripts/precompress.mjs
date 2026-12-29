// Vite empties this dedicated output directory before every build. Keep
// a single representation of large public assets in the Go executable.
import { readdir, readFile, writeFile, unlink } from 'node:fs/promises'
import { gzipSync } from 'node:zlib'
const directory = new URL('../static/build/assets/', import.meta.url)
let sourceBytes = 0
let packedBytes = 0
for (const name of await readdir(directory)) {
  if (!/^[\w.-]+\.(css|js)$/.test(name)) continue
  const path = new URL(name,directory)
  const data = await readFile(path)
  if (data.length < 1024) continue
  const packed = gzipSync(data,{level:9})
  if (packed.length >= data.length) continue
  await writeFile(new URL(name + '.gz',directory),packed,{flag:'wx'})
  await unlink(path)
  sourceBytes += data.length
  packedBytes += packed.length
}
console.log(`Embedded scripts and styles: ${sourceBytes} → ${packedBytes} bytes`)
