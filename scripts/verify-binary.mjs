// Run only on a trusted, locally built, native Linux executable.
// This checks packaging consistency. It cannot authenticate a publisher.
import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { lstatSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { checkEmbeds } from '../web/scripts/embedded.mjs'

const [input,version,arch]=process.argv.slice(2)
assert.ok(input&&version&&arch,'Pass the binary path, version and native architecture')
const binary=resolve(input)
const info=lstatSync(binary)
assert.ok(info.isFile()&&!(info.mode&0o6022),'Expected a regular executable with no set-ID or non-owner write bits')
function output(cmd,...args){
  return execFileSync(cmd,args,{encoding:'utf8',timeout:20000,maxBuffer:16<<20,env:{...process.env,LC_ALL:'C'}})
}
const go=(...args)=>output(process.env.GO||'go',...args).trim()
const hash=name=>createHash('sha256').update(readFileSync(name)).digest('hex')

assert.equal(go('env','GOHOSTOS'),'linux')
assert.equal(go('env','GOHOSTARCH'),arch,'Run on a matching native build host')
const build=go('version','-m',binary).split('\n')
assert.ok(build.includes('\tpath\tportal/cmd/portal'),'Wrong executable package')
for(const key of ['CGO_ENABLED=0','GOOS=linux','GOARCH='+arch,'-trimpath=true']){
  assert.ok(build.includes('\tbuild\t'+key),'Missing Go build flag '+key)
}
const program=output('readelf','--wide','--program-headers',binary)
assert.ok(/\bLOAD\b/.test(program)&&!/\b(INTERP|DYNAMIC)\b/.test(program),'Expected a static ELF executable')
assert.ok(!/GNU_STACK.*\bRWE\b/.test(program),'Executable stack')
const toolchain=go('env','GOVERSION')
assert.equal(output(binary,'version').trim(),'Portal '+version+' linux/'+arch+' '+toolchain)

const raw=output(binary,'sbom')
const notices=output(binary,'notices')
assert.ok(raw===readFileSync('internal/provenance/release/portal.cdx.json','utf8'),'Different SBOM in binary')
assert.ok(notices===readFileSync('internal/provenance/release/THIRD_PARTY_NOTICES.txt','utf8'),'Different license documents in binary')
assert.ok(notices.includes('Portal '+version+' | linux/'+arch+' | '+toolchain))
const bom=JSON.parse(raw)
assert.equal(bom.bomFormat,'CycloneDX')
assert.equal(bom.specVersion,'1.6')
assert.equal(bom.metadata.component.name,'Portal')
assert.equal(bom.metadata.component.version,version)
const properties=new Map(bom.metadata.component.properties.map(({name,value})=>[name,value]))
assert.equal(properties.get('portal:target'),'linux/'+arch)
assert.equal(properties.get('portal:toolchain'),toolchain)
for(const name of ['go.sum','web/package-lock.json']){
  assert.equal(properties.get('portal:'+name+':sha256'),hash(name),'Lockfile mismatch: '+name)
}
const frontend=checkEmbeds()
assert.equal(properties.get('portal:frontend:sha256'),frontend.digest)
assert.equal(properties.get('portal:frontend:files'),String(frontend.count))
const packages=new Set()
for(const item of bom.components){
  assert.ok(item.name&&item.version&&item.purl&&!packages.has(item.purl)&&notices.includes(item.purl),'Invalid component '+item.purl)
  packages.add(item.purl)
}
for(const dep of ['@xterm/xterm','react','hash-wasm','zstddec','@uiw/react-codemirror']){
  const name='pkg:npm/'+dep.split('/').map(encodeURIComponent).join('/')+'@'
  assert.ok([...packages].some(pkg=>pkg.startsWith(name)),'Missing component '+dep)
}
for(const row of build.filter(line=>line.startsWith('\tdep\t'))){
  const [,,name,ver,sum]=row.split('\t')
  assert.ok(bom.components.some(c=>c.name===name&&c.version===ver&&c.properties?.some(prop=>prop.value===sum)),'Missing Go module '+name)
}
console.log('Verified Portal '+version+' linux/'+arch+' · '+info.size+' bytes · '+frontend.count+' assets · '+packages.size+' components')
console.log(hash(binary)+'  '+input)
