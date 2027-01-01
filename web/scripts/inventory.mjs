// Build an offline runtime inventory. Never inspect ambient npm packages or
// emit absolute build paths. Missing notices must fail a release build.
import { checkEmbeds } from './embedded.mjs'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

process.chdir(fileURLToPath(new URL('../..',import.meta.url)))
const version=process.env.PORTAL_VERSION
const arch=process.env.GOARCH
if(!version||!arch||!/^[a-zA-Z0-9._+-]{1,100}$/.test(version))throw new Error('Invalid release version or architecture')
const read=path=>readFileSync(path,'utf8').replace(/\r\n/g,'\n').trimEnd()
const go=(...args)=>execFileSync(process.env.GO||'go',args,{encoding:'utf8'}).trim()
const property=(name,value)=>({name:'portal:'+name,value})
const sha256=path=>createHash('sha256').update(readFileSync(path)).digest('hex')
const frontend=checkEmbeds()
const components=new Map()
const noticeBlocks=new Map()

function add(component,root,extras=[]){
  const key=component.purl
  if(components.has(key))throw new Error('Duplicate component '+key)
  const notices=readdirSync(root).sort().filter(f=>/^(?:licen[sc]e|notice|copyrightnotice|patents)(?:\.(?:md|txt))?$/i.test(f))
    .map(f=>read(join(root,f)))
  notices.push(...extras)
  if(!notices.length||notices.some(t=>t.length<40))throw new Error('Missing license for '+key)
  const license=notices.join('\n\n')
  const ids=noticeBlocks.get(license)||[]
  ids.push(key)
  noticeBlocks.set(license,ids)
  components.set(key,{type:'library','bom-ref':key,...component})
}

const goLicenses={
  'github.com/boombuler/barcode':'MIT',
  'github.com/coder/websocket':'ISC',
  'github.com/klauspost/compress':'BSD-3-Clause AND MIT',
  'github.com/kr/fs':'BSD-3-Clause',
  'github.com/pkg/sftp':'BSD-2-Clause',
  'github.com/pquerna/otp':'Apache-2.0',
  'go.etcd.io/bbolt':'MIT',
  'golang.org/x/crypto':'BSD-3-Clause',
  'golang.org/x/net':'BSD-3-Clause',
  'golang.org/x/sys':'BSD-3-Clause',
  'golang.org/x/term':'BSD-3-Clause',
  'golang.org/x/text':'BSD-3-Clause',
  'golang.org/x/time':'BSD-3-Clause',
  stdlib:'BSD-3-Clause',
}
const golib=(name,ver,dir,properties)=>{
  const license=goLicenses[name]
  if(!license)throw new Error('Review Go license for '+name)
  const extra=name==='github.com/klauspost/compress'?[read(join(dir,'zstd/internal/xxhash/LICENSE.txt'))]:[]
  const licenses=license.includes(' AND ')?[{expression:license}]:[{license:{id:license}}]
  add({name,version:ver,purl:'pkg:golang/'+name+'@'+ver,licenses,properties},dir,extra)
}

const goroot=go('env','GOROOT')
const toolchain=go('env','GOVERSION')
golib('stdlib',toolchain.replace(/^go/,''),goroot,[property('source','Go runtime and standard library')])
const packages=go('list','-deps','-f','{{.ImportPath}}{{with .Module}}\t{{.Path}}\t{{.Version}}\t{{.Dir}}\t{{.Sum}}{{end}}','./cmd/portal').split('\n')
const modules=new Set(),vendor=new Set()
for(const line of packages){
  const [pkg,name,ver,dir,sum]=line.split('\t')
  if(pkg.startsWith('vendor/'))vendor.add(pkg.slice(7))
  if(!name||name==='portal'||modules.has(name))continue
  if(!sum?.startsWith('h1:')||!ver)throw new Error('Unpinned Go dependency '+name)
  modules.add(name)
  golib(name,ver,dir,[property('go:sum',sum)])
}
const vendored=join(goroot,'src/vendor')
const mapping=read(join(vendored,'modules.txt'))
for(const [,name,ver] of mapping.matchAll(/^# (\S+) (\S+)/gm)){
  if([...vendor].some(pkg=>pkg.startsWith(name+'/'))){
    golib(name,ver,join(vendored,name),[property('source','vendored by '+toolchain)])
  }
}

const dependencies=JSON.parse(read('web/package-lock.json')).packages
for(const key of Object.keys(dependencies).sort()){
  const entry=dependencies[key]
  if(!key||entry.dev)continue
  const root=join('web',key)
  const {name,version:ver}=JSON.parse(read(join(root,'package.json')))
  if(ver!==entry.version||!key.endsWith('node_modules/'+name)||!entry.license)throw new Error('Package lock mismatch at '+key)
  const [alg,encoded]=entry.integrity.split('-')
  const hash=Buffer.from(encoded,'base64')
  if(alg!=='sha512'||hash.length!==64)throw new Error('Review package integrity '+name)
  const parts=name.split('/')
  const extra=[]
  if(name.startsWith('@uiw/')&&ver==='4.25.19'){
    // Both published packages omit the upstream repository license file.
    // npm gitHead c810d0d7065f66d21a185b34d4bc9fe41e21873c.
    const license='third_party/uiw-LICENSE'
    if(sha256(license)!=='fd1f049b3bb5cbaf5143516b72dbc6805cd30cca0cda94edb37160e37662fd17')throw new Error('Review uiw license')
    extra.push(read(license))
  }
  if(name==='@panzoom/panzoom')extra.push(read(join(root,'MIT-License.txt')))
  if(name==='hash-wasm'){
    for (const file of ['sha256.c','argon2.c','blake2b.c']) {
      const c=read(join(root,'src',file)).match(/^\/\*[^]*?\*\//)?.[0]
      if(!c)throw new Error('Missing embedded C attribution for '+file)
      extra.push(c)
    }
  }
  add({
    name:parts.at(-1),group:parts.length===2?parts[0]:undefined,version:ver,
    purl:'pkg:npm/'+parts.map(encodeURIComponent).join('/')+'@'+ver,
    licenses:[{expression:entry.license}],hashes:[{alg:'SHA-512',content:hash.toString('hex')}],
    properties:[property('source','npm production lockfile')],
  },root,extra)
}

const order=[...components.keys()].sort()
const bom={
  $schema:'http://cyclonedx.org/schema/bom-1.6.schema.json',
  bomFormat:'CycloneDX',specVersion:'1.6',version:1,
  metadata:{
    component:{type:'application',name:'Portal',version,'bom-ref':'portal',properties:[
      property('target','linux/'+arch),property('toolchain',toolchain),
      property('frontend:sha256',frontend.digest),property('frontend:files',String(frontend.count)),
      property('go.sum:sha256',sha256('go.sum')),property('web/package-lock.json:sha256',sha256('web/package-lock.json')),
      property('inventory','Go runtime, imported modules and production npm lockfile including dependencies eligible for tree shaking'),
    ]},
  },
  components:order.map(k=>components.get(k)),
}
const notices=[
  'Portal third-party notices',
  'Portal '+version+' | linux/'+arch+' | '+toolchain,
  'The Go runtime, Go libraries, web dependencies, icons and fonts retain their respective licenses.',
  'The npm inventory includes production dependencies that may be removed by tree shaking.',
  'Portal SC is a locally subsetted version of @fontsource-variable/noto-sans-sc. The subset remains under OFL-1.1.',
  'Fonts from @fontsource-variable/inter and @fontsource-variable/jetbrains-mono retain their original licenses.',
  ...[...noticeBlocks].map(([text,keys])=>'\n'+('='.repeat(72))+'\n'+keys.sort().map(key=>key+'  '+decodeURIComponent(key.split('/').slice(1).join('/'))).join('\n')+'\n\n'+text),
]
const output='internal/provenance/release'
writeFileSync(join(output,'portal.cdx.json'),JSON.stringify(bom,null,2)+'\n')
writeFileSync(join(output,'THIRD_PARTY_NOTICES.txt'),notices.join('\n')+'\n')
console.log('Embedded inventory of '+components.size+' components in '+noticeBlocks.size+' notice groups')
