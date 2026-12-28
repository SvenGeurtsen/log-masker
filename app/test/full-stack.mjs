// Release check with the real local model. Fails when a limit in quality.json is broken.
// Uses the same planning and batches as the app. Needs a completed setup.
// node test/full-stack.mjs [folder with .venv and models]
import fs from 'node:fs'
import {spawn} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {engine} from './engine.mjs'
const {CaseTools,ModelRun}=engine,here=fileURLToPath(new URL('.',import.meta.url)),home=process.argv[2]||fileURLToPath(new URL('..',import.meta.url))
const limits=JSON.parse(fs.readFileSync(here+'quality.json','utf8')),py=home+(process.platform==='win32'?'/.venv/Scripts/python.exe':'/.venv/bin/python')
// The test runner also starts this file when it searches for tests. Only a direct call needs the model.
if(process.env.NODE_TEST_CONTEXT&&!fs.existsSync(py)){console.log('Skipped: the local model is not installed');process.exit(0)}
const child=spawn(py,['-u','server.py','--no-browser'],{cwd:home,stdio:['ignore','pipe','ignore']})
const broken=[],need=(ok,text)=>{if(!ok)broken.push(text)}
try{
  const origin=await new Promise((ok,no)=>{let s='';child.stdout.on('data',d=>{s+=d;const m=/Open (http:\/\/[\d.:]+)/.exec(s);if(m)ok(m[1])});child.on('exit',()=>no(Error('The model server stopped')))})
  need((await(await fetch(origin+'/health')).json()).includes('GLiNER'),'GLiNER is not available')
  const ask=async lines=>{const r=await fetch(origin+'/scan',{method:'POST',headers:{'Content-Type':'application/json','X-Log-Masker':'2',Origin:origin},body:JSON.stringify(lines)});if(!r.ok)throw Error();return(await r.json()).hits}
  const mask=async log=>{const read=await ModelRun.run(CaseTools.plan([log]),ask),b=CaseTools.process([log],[],{hybrid:true,answers:read.answers,unanswered:read.unanswered,model:{requested:true,available:true,stopped:read.stopped}});need(b.status.complete,'Incomplete coverage');return b.results[0]}
  // {+} splits token-like fixtures so that secret scanners do not flag them.
  const read=f=>JSON.parse(fs.readFileSync(here+f,'utf8').replaceAll('{+}',''))
  let tp=0,fp=0,fn=0
  for(const [i,{log,expected}] of read('regression.json').entries()){
    const hits=[...new Set((await mask(log)).reviewSpans.map(s=>log.slice(s.start,s.end)))],extra=hits.filter(v=>!expected.includes(v)),miss=expected.filter(v=>!hits.includes(v))
    if(extra.length||miss.length)console.log('case',i+1,{extra,miss})
    tp+=hits.length-extra.length;fp+=extra.length;fn+=miss.length
  }
  console.log('regression',{tp,fp,fn});need(fp<=limits.regression.falsePositives,'Regression: '+fp+' extra values');need(fn<=limits.regression.falseNegatives,'Regression: '+fn+' missed values')
  let hidden=0,total=0,kept=0,context=0,silent=0
  for(const c of read('soc-cases.json')){
    const r=await mask(c.log),leak=c.mask.filter(v=>r.text.includes(v)),lost=c.keep.filter(v=>!r.text.includes(v))
    if(leak.length||lost.length)console.log(c.id,{leak,lost,flags:r.findings.map(f=>f.type)})
    if(leak.length&&!r.findings.some(f=>f.severity!=='info'))silent++
    hidden+=c.mask.length-leak.length;total+=c.mask.length;kept+=c.keep.length-lost.length;context+=c.keep.length
  }
  console.log('SOC cases',`hidden ${hidden}/${total}`,`context ${kept}/${context}`,`silent ${silent}`)
  need(hidden>=limits.socCases.hidden,'SOC cases: a sensitive value is readable');need(kept>=limits.socCases.context,'SOC cases: useful context is lost');need(silent<=limits.socCases.silentDocuments,'SOC cases: a leak without a warning')
}finally{child.kill()}
if(broken.length){console.error('FAILED\n- '+[...new Set(broken)].join('\n- '));process.exitCode=1}else console.log('All limits met')
