import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {maskFiles,restoreFile,parts} from '../cli.mjs'
import {engine,mask} from './engine.mjs'
const room=t=>{const d=fs.mkdtempSync(path.join(os.tmpdir(),'lm-'));t.after(()=>fs.rmSync(d,{recursive:true,force:true}));return d}
const write=(d,n,s)=>{const f=path.join(d,n);fs.writeFileSync(f,s);return f}
const read=(d,n)=>fs.readFileSync(path.join(d,'out',n),'utf8')

test('parts join to the original and end on line breaks',t=>{
  const d=room(t),s=Array.from({length:500},(_,i)=>'régel '+i+' 😀 €').join('\r\n'),p=[...parts(write(d,'a.log',s),64)]
  assert.ok(p.length>50);assert.equal(p.join(''),s);assert.ok(p.slice(0,-1).every(x=>x.endsWith('\n')))
})
test('a private key is never split between parts',t=>{
  const d=room(t),key='-----BEGIN PRIVATE '+'KEY-----\n'+'QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n'.repeat(8)+'-----END PRIVATE '+'KEY-----\n'
  for(const p of parts(write(d,'k.log','x\n'.repeat(40)+key+'y\n'.repeat(90)),128))assert.equal(p.includes('BEGIN'),p.includes('END'))
})
test('parts give the same result as one pass, with exact restore',async t=>{
  const d=room(t),pass='correct horse battery'
  const rows=Array.from({length:400},(_,i)=>i%7?`src=10.0.${i%5}.${i%9} user=pjansen${i%6} host=ws${i%4}`:`{"ip":${167772161+i%3},"user":${1000+i%4}}`)
  rows.push('ws1.veld.example meldt pjansen3@veld.example','password=Zomer2026x','later Zomer2026x getypt, literal [USER_001]')
  const s=rows.join('\n')+'\n',f=write(d,'big.log',s)
  const report=await maskFiles([f],path.join(d,'out'),{mapping:true,passphrase:pass,size:700})
  const out=read(d,'masked-big.log')
  assert.ok(!/pjansen|10\.0\.|Zomer|ws1\b/.test(out));assert.equal(report.files[0].lines,rows.length)
  // Labels appear in the same places as in a single pass. Numbers may differ.
  const same=x=>{const n=new Map();return x.replace(/\[([A-Z]+)_\d+\]/g,(l,t)=>'<'+t+(n.get(l)||n.set(l,n.size).get(l))+'>')}
  assert.equal(same(out),same(mask(s,{hybrid:true}).text))
  await restoreFile(path.join(d,'out','masked-big.log'),path.join(d,'out','masked-big.log.lmmap'),path.join(d,'back.log'),pass)
  assert.equal(fs.readFileSync(path.join(d,'back.log'),'utf8').replaceAll('[REDACTED]','Zomer2026x'),s)
  await assert.rejects(restoreFile(path.join(d,'out','masked-big.log'),path.join(d,'out','masked-big.log.lmmap'),path.join(d,'b'),'wrong wrong wrong'),/passphrase/)
})
test('table columns stay known in every part',async t=>{
  const d=room(t),f=write(d,'t.csv','Tijd;Gebruiker;Werkstation\n'+Array.from({length:200},(_,i)=>`09:01;gebruiker${i};werkplek${i}`).join('\n'))
  await maskFiles([f],path.join(d,'out'),{size:300,mapping:true,passphrase:'correct horse battery'})
  const out=read(d,'masked-t.csv');assert.ok(!/gebruiker\d|werkplek\d/.test(out));assert.equal(out.split('Tijd;Gebruiker').length,2);assert.equal(out.split('\n').length,201)
  await restoreFile(path.join(d,'out','masked-t.csv'),path.join(d,'out','masked-t.csv.lmmap'),path.join(d,'b'),'correct horse battery')
  assert.equal(fs.readFileSync(path.join(d,'b'),'utf8'),fs.readFileSync(f,'utf8'))
})
test('files share labels',async t=>{
  const d=room(t);await maskFiles([write(d,'a.log','host=ws1'),write(d,'b.log','ws1.veld.example down')],path.join(d,'out'))
  assert.equal(read(d,'masked-a.log'),'host=[HOST_001]');assert.equal(read(d,'masked-b.log'),'[HOST_001] down')
})
test('the command reports by exit code and never overwrites its input',t=>{
  const d=room(t),cli=fileURLToPath(new URL('../cli.mjs',import.meta.url)),go=(...a)=>spawnSync(process.execPath,[cli,...a],{encoding:'utf8',env:{...process.env,LOG_MASKER_PASSPHRASE:''}})
  const ok=write(d,'ok.log','src=10.0.0.1'),bad=write(d,'bad.bin',Buffer.from([255,254,0]))
  assert.equal(go('mask',ok,'--out',d+'/out','--model','off').status,0)
  assert.equal(go('mask',ok,'--out',d+'/out','--model','off','--mapping').status,1)
  assert.equal(go('mask',bad,'--out',d+'/out','--model','off').status,1)
  assert.equal(go('mask',d+'/none','--out',d+'/out','--model','off').status,1)
  // The keep-list cannot release something that looks like a credential.
  assert.equal(go('mask',write(d,'w.log','value ghz_aaaaaaaaaaaaaaaa1234'),'--out',d+'/out','--model','off','--keep',write(d,'keep.txt','ghz_aaaaaaaaaaaaaaaa1234')).status,3)
  assert.deepEqual(fs.readdirSync(d+'/out'),['masked-ok.log'])
  assert.equal(fs.readFileSync(ok,'utf8'),'src=10.0.0.1')
})
test('model answers move to every line with the same template',()=>{
  const {CaseTools}=engine,docs=['10:01 src=10.0.0.1 gemeld door Xyzzo Qwerf\n10:02 src=10.0.0.22 gemeld door Xyzzo Qwerf'],plan=CaseTools.plan(docs)
  assert.equal(plan.length,1);const a=plan[0].line.indexOf('Xyzzo')
  const answers=CaseTools.answered(plan,[[{type:'PERSON',engine:'GLiNER',score:.9,detector:'ner',start:a,end:a+11}]])
  assert.equal(CaseTools.process(docs,[],{hybrid:true,answers}).results[0].text,'10:01 src=[IP_001] gemeld door [PERSON_001]\n10:02 src=[IP_002] gemeld door [PERSON_001]')
})
