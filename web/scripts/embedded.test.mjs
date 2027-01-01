import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, linkSync, rmSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { checkEmbeds } from './embedded.mjs'

test('allow only release artifacts and include their bytes in the manifest digest',t=>{
  const base=mkdtempSync(join(tmpdir(),'portal-embed-'))
  t.after(()=>rmSync(base,{recursive:true,force:true}))
  const release=join(base,'internal/provenance/release')
  const web=join(base,'web/static/build')
  const assets=join(web,'assets')
  for(const dir of [release,assets])mkdirSync(dir,{recursive:true})
  const file=path=>writeFileSync(path,'test')
  file(join(release,'README.txt'))
  assert.throws(()=>checkEmbeds(base),/Incomplete/)
  file(join(web,'portal.svg'))
  file(join(web,'index.html'))
  for(const name of ['index-12345678.js.gz','index-ABCDEFG_.css','login-qqwwerty.woff2','checksum.worker-AbCDe_gh.js.gz','xterm-98765432.js']){
    file(join(assets,name))
  }
  assert.throws(()=>checkEmbeds(base),/Incomplete/)
  file(join(assets,'terminal.worker-AbCDe_gh.js.gz'))
  assert.throws(()=>checkEmbeds(base),/Incomplete/)
  file(join(assets,'login.worker-AbCDe_gh.js.gz'))
  const original=checkEmbeds(base)
  assert.equal(original.count,9)
  assert.equal(checkEmbeds(base).digest,original.digest)
  writeFileSync(join(web,'index.html'),'changed')
  assert.notEqual(checkEmbeds(base).digest,original.digest)
  for(const path of [join(web,'master.key'),join(web,'..','.env'),join(web,'portal.db'),join(assets,'index-testabcd.js.map'),join(release,'sensitive.txt')]){
    file(path)
    assert.throws(()=>checkEmbeds(base),/unexpected/)
    unlinkSync(path)
  }
  for(const link of [symlinkSync,linkSync]){
    const target=join(assets,'font-12345678.woff2')
    const source=join(base,'other')
    file(source)
    link(source,target)
    assert.throws(()=>checkEmbeds(base),/unexpected/)
    unlinkSync(target)
  }
})
