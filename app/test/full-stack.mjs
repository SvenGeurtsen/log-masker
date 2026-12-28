// Regression check with both Python models. Needs a completed setup.
// Pass another installation folder to use its environment and models.
import fs from 'node:fs'
import {execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {mask} from './engine.mjs'
const here=fileURLToPath(new URL('.',import.meta.url)),home=process.argv[2]||fileURLToPath(new URL('..',import.meta.url))
const py=home+(process.platform==='win32'?'/.venv/Scripts/python.exe':'/.venv/bin/python')
const code='import server,json,sys\nserver.load()\ndef lm(t):\n    import re\n    r=[(m.start(),m[0]) for m in re.finditer(r"[^\\r\\n]+",t)]\n    return {"hits":[[dict(h,start=h["start"]+server.units(t[:p]),end=h["end"]+server.units(t[:p])) for (p,_),x in zip(r,server.scan([l for _,l in r])["hits"]) for h in x]]}\nassert server.engines\nprint(json.dumps([[lm(c["log"]) for c in json.loads(open(f,encoding="utf8").read().replace("{+}",""))] for f in sys.argv[1:]]))'
const files=['regression.json','soc-cases.json'].map(f=>here+f)
const [a,b]=JSON.parse(execFileSync(py,['-c',code,...files],{cwd:home,encoding:'utf8',maxBuffer:1<<28,stdio:['ignore','pipe','ignore']}).trim().split('\n').at(-1))
// {+} splits token-like fixtures so that secret scanners do not flag them.
const read=f=>JSON.parse(fs.readFileSync(f,'utf8').replaceAll('{+}',''))
let tp=0,fp=0,fn=0
read(files[0]).forEach(({log,expected},i)=>{
  const hits=[...new Set(mask(log,{hybrid:true,remoteHits:a[i].hits}).reviewSpans.map(s=>log.slice(s.start,s.end)))]
  const extra=hits.filter(v=>!expected.includes(v)),miss=expected.filter(v=>!hits.includes(v))
  if(extra.length||miss.length)console.log('case',i+1,{extra,miss})
  tp+=hits.length-extra.length;fp+=extra.length;fn+=miss.length
})
console.log('regression',{tp,fp,fn})
let hidden=0,total=0,kept=0,context=0
read(files[1]).forEach((c,i)=>{
  const r=mask(c.log,{hybrid:true,remoteHits:b[i].hits}),leak=c.mask.filter(v=>r.text.includes(v)),lost=c.keep.filter(v=>!r.text.includes(v))
  if(leak.length||lost.length)console.log(c.id,{leak,lost,flags:r.findings.map(f=>f.type)})
  hidden+=c.mask.length-leak.length;total+=c.mask.length;kept+=c.keep.length-lost.length;context+=c.keep.length
})
console.log('development SOC cases',`hidden ${hidden}/${total}`,`context ${kept}/${context}`)
if(fp||fn)process.exitCode=1
