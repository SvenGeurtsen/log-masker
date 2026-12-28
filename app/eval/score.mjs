// Measure masking on labelled documents. Never tune on a set you report.
// node eval/score.mjs <documents.jsonl> [--python <folder with .venv and models>] [--hits <file.json>] [--misses]
import fs from 'node:fs'
import {execFileSync} from 'node:child_process'
import {mask} from '../test/engine.mjs'
const args=process.argv.slice(2),py=args.includes('--python')?args[args.indexOf('--python')+1]:null
const docs=fs.readFileSync(args[0],'utf8').trim().split('\n').map(l=>JSON.parse(l))
let remote=args.includes('--hits')?JSON.parse(fs.readFileSync(args[args.indexOf('--hits')+1],'utf8')):[]
if(py){
  // Documents travel through standard input. No copy of the text is written to disk.
  const code='import json,re,sys\nsys.stdin.reconfigure(encoding="utf8")\ndocs=json.load(sys.stdin)\nimport server\nserver.load()\ndef lm(t):\n    r=[(m.start(),m[0]) for m in re.finditer(r"[^\\r\\n]+",t)]\n    return [dict(h,start=h["start"]+server.units(t[:p]),end=h["end"]+server.units(t[:p])) for (p,_),x in zip(r,server.scan([l for _,l in r])["hits"]) for h in x]\nprint(json.dumps([lm(d) for d in docs]))'
  remote=JSON.parse(execFileSync(py+(process.platform==='win32'?'/.venv/Scripts/python.exe':'/.venv/bin/python'),['-c',code],{cwd:py,input:JSON.stringify(docs.map(d=>d.log)),encoding:'utf8',maxBuffer:1<<29,stdio:['pipe','pipe','ignore']}).trim().split('\n').at(-1))
}
const type={IPV6:'IP',FIREWALL:'HOST',CLIENT:'ORG',PHONE:'PHONE'}
const rows=docs.map((d,i)=>{
  const done=mask(d.log,{hybrid:true,remoteHits:[remote[i]||[]]}),hits=done.reviewSpans,warned=done.findings.some(f=>f.severity!=='info'),covered=new Uint8Array(d.log.length)
  for(const h of hits)covered.fill(1,h.start,h.end)
  const r={source:d.source,lang:d.lang,values:[],keep:[],extra:0}
  const wanted=new Uint8Array(d.log.length)
  for(const s of d.spans){
    const chars=covered.subarray(s.start,s.end),n=chars.reduce((a,b)=>a+b,0)
    if(s.type==='KEEP'){r.keep.push(n===0);if(n&&args.includes('--misses'))console.log('LOST',d.id,d.log.slice(s.start,s.end));continue}
    wanted.fill(1,s.start,s.end)
    const same=hits.find(h=>h.start<=s.start&&h.end>=s.end)
    r.values.push({type:s.type,full:n===s.end-s.start,typed:!!same&&(type[same.type]||same.type)===s.type})
    if(n<s.end-s.start&&args.includes('--misses'))console.log('MISS',d.id,s.type,d.log.slice(s.start,s.end))
  }
  // A prediction without any labelled character is a false positive.
  for(const h of hits)if(!wanted.subarray(h.start,h.end).some(Boolean)){r.extra++;if(args.includes('--misses'))console.log('EXTRA',d.id,h.type,d.log.slice(h.start,h.end))}
  r.warned=warned;r.hits=hits.length;return r
})
const sum=(a,f)=>a.reduce((n,x)=>n+f(x),0)
function metrics(rs){
  const total=sum(rs,r=>r.values.length),full=sum(rs,r=>r.values.filter(v=>v.full).length),hits=sum(rs,r=>r.hits),extra=sum(rs,r=>r.extra)
  const recall=full/(total||1),precision=(hits-extra)/(hits||1)
  return {recall,precision,f1:2*recall*precision/(recall+precision||1),type:sum(rs,r=>r.values.filter(v=>v.typed).length)/(total||1),clean:sum(rs,r=>+r.values.every(v=>v.full))/rs.length,silent:sum(rs,r=>+(!r.warned&&r.values.some(v=>!v.full)))/rs.length,context:sum(rs,r=>r.keep.filter(Boolean).length)/(sum(rs,r=>r.keep.length)||1)}
}
// Resample whole documents, because values inside one document are related.
let seed=12345;const rnd=()=>{seed=(seed+0x9E3779B9)>>>0;let z=seed;z=Math.imul(z^z>>>16,0x21f0aaad);z=Math.imul(z^z>>>15,0x735a2d97);return((z^z>>>15)>>>0)/4294967296}
const boots=Array.from({length:1000},()=>metrics(Array.from(rows,()=>rows[Math.floor(rnd()*rows.length)])))
const pct=x=>(100*x).toFixed(1)
const all=metrics(rows)
console.log(`${docs.length} documents, ${sum(rows,r=>r.values.length)} sensitive values, ${py||remote.length?'with Python models':'rules + embedded models'}`)
for(const k of Object.keys(all)){const v=boots.map(b=>b[k]).sort((a,b)=>a-b);console.log(({recall:'recall (value fully hidden)',precision:'precision',f1:'F1',type:'correct type',clean:'documents without a leak',silent:'leak without a warning',context:'context kept'})[k].padEnd(30),pct(all[k])+'%  95% CI '+pct(v[25])+' - '+pct(v[974]))}
const group=(name,keys,f)=>{console.log('\n'+name);for(const k of keys)console.log('  '+k.padEnd(15),f(k))}
group('recall by type',[...new Set(rows.flatMap(r=>r.values.map(v=>v.type)))].sort(),k=>{const v=rows.flatMap(r=>r.values.filter(x=>x.type===k));return pct(v.filter(x=>x.full).length/v.length)+'%  type '+pct(v.filter(x=>x.typed).length/v.length)+'%  n='+v.length})
group('recall by source',[...new Set(rows.map(r=>r.source))],k=>{const m=metrics(rows.filter(r=>r.source===k));return pct(m.recall)+'%  context '+pct(m.context)+'%'})
group('recall by language',[...new Set(rows.map(r=>r.lang))],k=>pct(metrics(rows.filter(r=>r.lang===k)).recall)+'%')
