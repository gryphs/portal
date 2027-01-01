// Guard the actual two Go embed roots, including hidden files. Detect stale
// build outputs, unexpected files and links before assembling a release.
import { createHash } from 'node:crypto'
import { lstatSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

const fail=path=>{throw new Error('Review unexpected embedded file or directory: '+JSON.stringify(path))}
const sha256=data=>createHash('sha256').update(data).digest('hex')

function entries(path) {
  if(!lstatSync(path).isDirectory())fail(path)
  return readdirSync(path).sort()
}
function regular(path) {
  const stat=lstatSync(path)
  if(!stat.isFile()||stat.nlink!==1||!stat.size)fail(path)
}
export function checkEmbeds(base='.') {
  const release=join(base,'internal/provenance/release')
  const metadata=['README.txt','portal.cdx.json','THIRD_PARTY_NOTICES.txt']
  const names=entries(release)
  if(!names.includes('README.txt'))fail(release)
  for(const name of names){
    if(!metadata.includes(name))fail(join(release,name))
    regular(join(release,name))
  }
  const root=join(base,'web/static')
  const dirs=['build','build/assets']
  const manifest=[]
  for(const dir of ['',...dirs]){
    for(const entry of entries(join(root,dir))){
      const name=join(dir,entry)
      if(dirs.includes(name))continue
      if(!['README.txt','build/index.html','build/portal.svg'].includes(name)&&
        !/^build\/assets\/[A-Za-z0-9_][\w.-]*-[\w-]{8}\.(?:woff2|(?:js|css)(?:\.gz)?)$/.test(name))fail(name)
      const path=join(root,name)
      regular(path)
      if(name==='README.txt')continue
      manifest.push([name,sha256(readFileSync(path))])
    }
  }
  for(const required of [/^build\/index\.html$/,/^build\/portal\.svg$/,/\/index-.*\.js(?:\.gz)?$/,/\/index-.*\.css(?:\.gz)?$/,
    /\/xterm-.*\.js(?:\.gz)?$/,/\/terminal\.worker-.*\.js(?:\.gz)?$/,/\/checksum\.worker-.*\.js(?:\.gz)?$/,/\/login.worker-.*\.js(?:\.gz)?$/,/\/login-.*\.woff2$/]){
    if(!manifest.some(([path])=>required.test(path)))throw new Error('Incomplete frontend. Run make frontend before packaging.')
  }
  return {count:manifest.length,digest:sha256(JSON.stringify(manifest))}
}
