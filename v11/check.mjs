/* Optional regression check. Node 20+ and the local Python environment. */
import fs from 'node:fs'
import vm from 'node:vm'
import {execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
process.chdir(fileURLToPath(new URL('.',import.meta.url)))
const cases=JSON.parse(fs.readFileSync('samples.json','utf8'))
const py=process.platform==='win32'?'.venv/Scripts/python.exe':'.venv/bin/python'
const output=execFileSync(py,['-c',`import server,json
server.load()
assert len(server.engines)==2
print(json.dumps([server.scan([x['log']]) for x in json.load(open('samples.json',encoding='utf8'))]))`],{encoding:'utf8',stdio:['ignore','pipe','inherit']})
const predictions=JSON.parse(output.trim().split('\n').at(-1))
const html=fs.readFileSync('Log-Masker-v11.html','utf8')
const code=Array.from(html.matchAll(/<script data-engine>([\s\S]*?)<\/script>/g),m=>m[1]).join('\n')
const tools=vm.runInNewContext(code+'\nCaseTools',{atob,btoa,TextEncoder,TextDecoder,console,URL,crypto:globalThis.crypto})
let tp=0,fp=0,fn=0
for(const [i,{log,expected}] of cases.entries()){
 const r=predictions[i]
 if(r.engines.length!==2||r.partial)throw Error('Incomplete advanced scan')
 const out=tools.process([log],[],{hybrid:true,remoteHits:r.hits}).results[0]
 const hits=[...new Set(out.reviewSpans.map(m=>log.slice(m.start,m.end)))]
 const extra=hits.filter(x=>!expected.includes(x)),miss=expected.filter(x=>!hits.includes(x))
 if(extra.length||miss.length)console.log(i+1,{extra,miss})
 tp+=hits.length-extra.length;fp+=extra.length;fn+=miss.length
}
console.log({cases:cases.length,tp,fp,fn})
if(fp||fn)process.exitCode=1
