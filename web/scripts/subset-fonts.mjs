// Build offline, deterministic subsets of the bundled OFL-licensed Noto Sans SC.
// Keep the original unicode-range faces available for arbitrary node content.
import { readFile, readdir, writeFile, mkdir } from 'node:fs/promises'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import subset from 'subset-font'

const web=dirname(dirname(fileURLToPath(import.meta.url)))
const source=join(web,'src')
const out=join(web,'.generated')
const file='node_modules/@fontsource-variable/noto-sans-sc/files/noto-sans-sc-chinese-simplified-wght-normal.woff2'
const font=await readFile(join(web,file))
const sources=(await readdir(source,{recursive:true})).filter(n=>/\.tsx?$/.test(n)).map(n=>n.replaceAll('\\','/')).sort()
const auth=['auth.tsx','loginWork.ts','main.tsx','admin/Enrollment.tsx','admin/Recovery.tsx','ui.tsx','api.ts']
const common=['Console.tsx','workspace.ts','model.ts','nodes/NodeList.tsx','nodes/Dashboard.tsx','nodes/Trend.tsx','nodes/MountTable.tsx','format.ts']
const ops=sources.filter(n=>!auth.includes(n)&&!common.includes(n))
for(const name of ['errors','alerts'])ops.push(relative(source,join(web,'..','internal','api',name+'.go')))
const seen=new Set()
let css='/* Noto Sans SC subsets. See third-party notices for the SIL Open Font License. */\n'
await mkdir(out,{recursive:true})
for(const [id,names] of Object.entries({login:auth,console:common,tools:ops})){
  const chars=new Set()
  for(const name of names){
    const text=await readFile(join(source,name),'utf8')
    for(const c of text.match(/[\u3000-\u303f\u3400-\u9fff\uff01-\uffee\u2014\u2026]/gu)||[]){
      if(!seen.has(c))chars.add(c)
      seen.add(c)
    }
  }
  const glyphs=[...chars].sort()
  const data=await subset(font,glyphs.join(''),{targetFormat:'woff2',preserveNameIds:[0,1,2,4,5,6,13,14]})
  await writeFile(join(out,id+'.woff2'),data)
  css+='@font-face{font-family:"Portal SC";font-weight:100 900;font-display:swap;font-style:normal;src:url("./'+id+'.woff2") format("woff2");unicode-range:'+glyphs.map(c=>'U+'+c.codePointAt(0).toString(16)).join(',')+'}\n'
  console.log('Noto Sans SC',id,glyphs.length,'characters,',data.byteLength,'bytes')
}
await writeFile(join(out,'cjk.css'),css)
