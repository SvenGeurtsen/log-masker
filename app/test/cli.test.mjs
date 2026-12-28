import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {maskFiles,restoreFile,parts} from '../cli.mjs'
import {engine,mask,run} from './engine.mjs'
const pass='correct horse battery'
const room=t=>{const d=fs.mkdtempSync(path.join(os.tmpdir(),'lm-'));t.after(()=>fs.rmSync(d,{recursive:true,force:true}));return d}
const write=(d,n,s)=>{const f=path.join(d,n);fs.writeFileSync(f,s);return f}
const read=(d,n)=>fs.readFileSync(path.join(d,'out',n),'utf8')
// Labels may be numbered differently, but must be in the same places.
const same=x=>{const n=new Map();return x.replace(/\[([A-Z]+)_\d+\]/g,(l,t)=>'<'+t+(n.get(l)??n.set(l,n.size).get(l))+'>')}

test('parts join to the original and end on line breaks',t=>{
  const d=room(t),s=Array.from({length:500},(_,i)=>'régel '+i+' 😀 €').join('\r\n'),p=[...parts(write(d,'a.log',s),64)]
  assert.ok(p.length>50);assert.equal(p.join(''),s);assert.ok(p.slice(0,-1).every(x=>x.endsWith('\n')))
})
test('a short last line without a line break is no separate part',t=>{
  const d=room(t);assert.equal([...parts(write(d,'a.log','one\ntwo\nthree'))].length,1)
})
test('a private key is never split between parts',t=>{
  const d=room(t),key='-----BEGIN PRIVATE '+'KEY-----\n'+'QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n'.repeat(8)+'-----END PRIVATE '+'KEY-----\n'
  for(const p of parts(write(d,'k.log','x\n'.repeat(40)+key+'y\n'.repeat(90)),128))assert.equal(p.includes('BEGIN'),p.includes('END'))
})
test('parts give the same result as one pass, with exact restore',async t=>{
  const d=room(t)
  const rows=Array.from({length:400},(_,i)=>i%7?`src=10.0.${i%5}.${i%9} user=pjansen${i%6} host=ws${i%4}`:`{"ip":${167772161+i%3},"user":${1000+i%4}}`)
  rows.push('ws1.veld.example meldt pjansen3@veld.example','password=Zomer2026x','later Zomer2026x getypt, literal [USER_001]')
  const s=rows.join('\n')+'\n',f=write(d,'big.log',s)
  const report=await maskFiles([f],path.join(d,'out'),{mapping:path.join(d,'private'),passphrase:pass,size:700,whole:0})
  const out=read(d,'masked-001.log')
  assert.ok(!/pjansen|10\.0\.|Zomer|ws1\b/.test(out));assert.equal(report.documents[0].lines,rows.length);assert.equal(report.coverage.lines,rows.length)
  assert.equal(same(out),same(mask(s,{hybrid:true}).text))
  const map=path.join(d,'private','mapping-001.lmmap')
  await restoreFile(path.join(d,'out','masked-001.log'),map,path.join(d,'back.log'),pass)
  assert.equal(fs.readFileSync(path.join(d,'back.log'),'utf8').replaceAll('[REDACTED]','Zomer2026x'),s)
  await assert.rejects(restoreFile(path.join(d,'out','masked-001.log'),map,path.join(d,'b'),'wrong wrong wrong'),/passphrase/)
  fs.appendFileSync(path.join(d,'out','masked-001.log'),'x')
  await assert.rejects(restoreFile(path.join(d,'out','masked-001.log'),map,path.join(d,'b'),pass),/another file, or the masked file was changed/)
})
test('names that only a model finds are shared between parts',async t=>{
  const d=room(t),s='Gesproken met Xyzzo Qwerfmans over het ticket.\n'+'regel zonder naam\n'.repeat(60)+'dossier Xyzzo Qwerfmans gesloten\n'
  const model={ask:async lines=>lines.map(l=>{const a=l.indexOf('met Xyzzo Qwerfmans');return a<0?[]:[{type:'PERSON',engine:'GLiNER',score:.95,detector:'ner',start:a+4,end:a+19}]})}
  await maskFiles([write(d,'a.log',s)],path.join(d,'out'),{model,size:400,whole:0})
  assert.ok(!read(d,'masked-001.log').includes('Qwerfmans'))
})
test('app and command line give the same text',async t=>{
  const d=room(t),cases=JSON.parse(fs.readFileSync(new URL('./soc-cases.json',import.meta.url),'utf8').replaceAll('{+}','')).map(c=>c.log)
  const files=cases.map((s,i)=>write(d,'c'+i+'.log',s)),report=await maskFiles(files,path.join(d,'out'))
  const app=run(cases,{hybrid:true}).results
  report.documents.forEach((x,i)=>{if(x.output)assert.equal(read(d,x.output),app[i].text)})
  assert.ok(report.documents.filter(x=>x.output).length>=cases.length-1)
})
test('table columns stay known in every part',async t=>{
  const d=room(t),f=write(d,'t.csv','Tijd;Gebruiker;Werkstation\n'+Array.from({length:200},(_,i)=>`09:01;gebruiker${i};werkplek${i}`).join('\n'))
  await maskFiles([f],path.join(d,'out'),{size:300,whole:0,mapping:path.join(d,'private'),passphrase:pass})
  const out=read(d,'masked-001.csv');assert.ok(!/gebruiker\d|werkplek\d/.test(out));assert.equal(out.split('Tijd;Gebruiker').length,2);assert.equal(out.split('\n').length,201)
  await restoreFile(path.join(d,'out','masked-001.csv'),path.join(d,'private','mapping-001.lmmap'),path.join(d,'b'),pass)
  assert.equal(fs.readFileSync(path.join(d,'b'),'utf8'),fs.readFileSync(f,'utf8'))
})
test('files share labels and keep neutral names',async t=>{
  const d=room(t),r=await maskFiles([write(d,'Gemeente Fictief.log','host=ws1'),write(d,'b.json','{"m":"ws1.veld.example down"}')],path.join(d,'out'))
  assert.equal(read(d,'masked-001.log'),'host=[HOST_001]');assert.equal(read(d,'masked-002.json'),'{"m":"[HOST_001] down"}')
  assert.deepEqual(fs.readdirSync(path.join(d,'out')).sort(),['masked-001.log','masked-002.json']);assert.ok(!JSON.stringify(r).includes('Fictief'))
})
test('UTF-16 files of Windows tools are read',async t=>{
  const d=room(t),s='Account Name:\t\tpjansen\r\nhost=ws1'
  await maskFiles([write(d,'u.log',Buffer.concat([Buffer.from([255,254]),Buffer.from(s,'utf16le')]))],path.join(d,'out'))
  assert.equal(read(d,'masked-001.log'),'Account Name:\t\t[USER_001]\r\nhost=[HOST_001]')
})
test('coverage never counts text the model did not read',async t=>{
  const d=room(t),words='printer queue backup update window folder ticket report'.split(' '),long='note '+Array.from({length:4000},(_,i)=>words[(i*i+3*i)%8|0]+words[(i>>3)%8]).join(' ')+' written by Someone',f=write(d,'l.log',long+'\nshort line for you\n')
  const lengths=[];let r=await maskFiles([f],path.join(d,'a'),{model:{ask:async l=>{lengths.push(...l.map(x=>x.length));return l.map(()=>[])}}})
  assert.ok(lengths.every(n=>n>0&&n<=2048+320));assert.ok(lengths.length>5)
  assert.equal(r.coverage.model.percent,100);assert.equal(r.complete,true);assert.equal(r.exitCode,2)
  let calls=0;r=await maskFiles([f],path.join(d,'b'),{model:{ask:async l=>{if(calls++)throw Error('gone');return l.map(()=>[])}},whole:0,size:30000})
  assert.equal(r.complete,true,'one batch was enough')
  r=await maskFiles([f],path.join(d,'c'),{model:{ask:async()=>{throw Error('gone')}}})
  assert.equal(r.state,'partial');assert.equal(r.coverage.model.read,0);assert.equal(r.coverage.model.stopped,'failed');assert.equal(r.coverage.model.failed+r.coverage.model.skipped,2);assert.equal(r.exitCode,5)
  r=await maskFiles([f],path.join(d,'e'),{model:{ask:async l=>l.map(()=>[])},minutes:1e-9})
  assert.equal(r.coverage.model.stopped,'time-limit');assert.equal(r.exitCode,5)
})
test('unattended use is the only way to exit code 0',async t=>{
  const d=room(t),f=write(d,'a.log','src=10.0.0.1 action=deny'),model={ask:async l=>l.map(()=>[])}
  assert.equal((await maskFiles([f],path.join(d,'a'),{model})).exitCode,2)
  assert.equal((await maskFiles([f],path.join(d,'b'),{model,unattended:true})).exitCode,0)
  assert.equal((await maskFiles([f],path.join(d,'c'),{modelMode:'auto',unattended:true})).exitCode,2)
  assert.equal((await maskFiles([write(d,'n.log','nothing here')],path.join(d,'e'),{model,unattended:true})).exitCode,2)
})
test('an unknown source never gives exit code 0, also in parts and next to known files',async t=>{
  const d=room(t),known='src=10.0.0.1 action=deny proto=tcp\n'.repeat(40),model={ask:async l=>l.map(()=>[])},go=(files,o)=>maskFiles(files,path.join(d,'o'+Math.random()),{model,unattended:true,...o})
  const a=write(d,'a.log',known),b=write(d,'b.log',known+'src=10.0.0.1 zorgpad=velvet\n'+known)
  assert.equal((await go([a])).exitCode,0)
  for(const o of [{},{whole:0,size:300}]){const r=await go([b],o);assert.equal(r.exitCode,2);assert.equal(r.state,'review-required');assert.ok(r.reasons.includes('unknown-source'));assert.equal(r.complete,true)}
  const both=await go([a,b]);assert.equal(both.exitCode,2);assert.deepEqual(both.documents.map(x=>x.state),['ready','review-required'])
})
test('cancelling keeps no output and no temporary file',async t=>{
  const d=room(t),abort=new AbortController(),f=write(d,'a.log','src=10.0.0.1 gemeld door iemand\n'.repeat(50))
  await assert.rejects(maskFiles([f],path.join(d,'out'),{signal:abort.signal,model:{ask:async l=>{abort.abort();return l.map(()=>[])}}}),e=>e.exitStatus===5)
  assert.deepEqual(fs.readdirSync(path.join(d,'out')),[])
})
test('leftovers of an interrupted run are removed',async t=>{
  const d=room(t);fs.mkdirSync(path.join(d,'out'));write(path.join(d,'out'),'.log-masker-123-0.part','half');write(path.join(d,'out'),'mine.part','keep')
  await maskFiles([write(d,'a.log','src=10.0.0.1')],path.join(d,'out'))
  assert.deepEqual(fs.readdirSync(path.join(d,'out')).sort(),['masked-001.log','mine.part'])
})
test('the command reports by exit code and never leaves stale or overwritten output',t=>{
  const d=room(t),cli=fileURLToPath(new URL('../cli.mjs',import.meta.url)),go=(...a)=>spawnSync(process.execPath,[cli,...a],{encoding:'utf8',env:{...process.env,LOG_MASKER_PASSPHRASE:''}})
  const ok=write(d,'ok.log','src=10.0.0.1'),out=d+'/out',keep=write(d,'keep.txt','ghz_aaaaaaaaaaaaaaaa1234')
  let r=go('mask',ok,'--out',out,'--model','off','--report',d+'/r.json');assert.equal(r.status,2);assert.ok(!r.stderr.includes('ok.log'))
  assert.equal(JSON.parse(fs.readFileSync(d+'/r.json')).approval,'required')
  assert.equal(go('mask',ok,'--out',out,'--model','off').status,1,'existing output')
  assert.equal(go('mask',ok,'--out',d+'/m','--model','off','--mapping',d+'/p').status,1,'no passphrase')
  assert.equal(go('mask',write(d,'bad.bin',Buffer.from([200,201,0])),'--out',d+'/x','--model','off').status,1)
  assert.equal(go('mask',d+'/none','--out',d+'/x','--model','off').status,1)
  // The keep-list cannot release something that looks like a credential.
  r=go('mask',write(d,'ok.log','value ghz_aaaaaaaaaaaaaaaa1234'),'--out',out,'--model','off','--keep',keep,'--force')
  assert.equal(r.status,3);assert.deepEqual(fs.readdirSync(out),[],'the older result is gone')
  if(!fs.existsSync(new URL('../models/gliner',import.meta.url))){const q=go('mask',ok,'--out',d+'/q','--model','required');assert.equal(q.status,4);assert.ok(!fs.existsSync(d+'/q'))}
  assert.equal(go('mask',ok,'--out',d+'/s','--mapping',d+'/s/private','--model','off').status,1)
})
test('model answers move to every line with the same template',()=>{
  const {CaseTools}=engine,docs=['10:01 src=10.0.0.1 gemeld door Xyzzo Qwerf\n10:02 src=10.0.0.22 gemeld door Xyzzo Qwerf'],plan=CaseTools.plan(docs)
  assert.equal(plan.length,1);const a=plan[0].line.indexOf('Xyzzo')
  const answers=CaseTools.answered(plan,[[{type:'PERSON',engine:'GLiNER',score:.9,detector:'ner',start:a,end:a+11}]])
  assert.equal(CaseTools.process(docs,[],{hybrid:true,answers}).results[0].text,'10:01 src=[IP_001] gemeld door [PERSON_001]\n10:02 src=[IP_002] gemeld door [PERSON_001]')
})
