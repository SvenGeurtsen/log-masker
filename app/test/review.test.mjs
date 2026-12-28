import test from 'node:test'
import assert from 'node:assert/strict'
import {engine,run,restore} from './engine.mjs'
const {CaseTools,Review,RunStatus,ModelRun,Segments}=engine
const docs=['user=kvolkov host=srv-a1 src=10.4.4.4 password=Zomer2026!\nGesproken met Xyzzo Qwerfmans, kvolkov@veld.example','srv-a1 en kvolkov opnieuw, {"user":1001}']
const options={hybrid:true,model:{requested:false}}
const pick=(snap,test)=>snap.spans.map((list,i)=>list.flatMap((s,id)=>test(s,docs[i].slice(s.start,s.end))?[id]:[]))

test('choices only change the chosen values',()=>{
  const snap=CaseTools.analyze(docs,[],options),frozen=JSON.stringify(snap.spans),all=CaseTools.finish(docs,snap,options)
  const some=CaseTools.finish(docs,snap,options,pick(snap,(s,v)=>s.type==='USER'&&v==='kvolkov'))
  const label=all.results[0].reviewSpans.find(s=>s.type==='USER').label
  // The email shares the label of the account but was not chosen.
  assert.equal(some.results[1].text,all.results[1].text.replace(label,'kvolkov'))
  assert.ok(some.results[0].text.startsWith('user=kvolkov '));assert.ok(!some.results[0].text.includes('kvolkov@'))
  assert.equal(some.results[0].reviewSpans.length,all.results[0].reviewSpans.length-1)
  assert.equal(JSON.stringify(snap.spans),frozen,'the snapshot never changes')
  assert.deepEqual(CaseTools.finish(docs,snap,options).results.map(r=>r.text),all.results.map(r=>r.text),'choosing everything again gives the first result')
})
test('no detector runs after the analysis',()=>{
  const snap=CaseTools.analyze(docs,[],options),keep=engine.LogMasker.find
  engine.LogMasker.find=()=>{throw Error('detection after review')}
  try{assert.equal(CaseTools.finish(docs,snap,options,[[0],[]]).results.length,2)}finally{engine.LogMasker.find=keep}
})
test('credentials stay redacted whatever is chosen',()=>{
  const snap=CaseTools.analyze(docs,[],options),r=CaseTools.finish(docs,snap,options,pick(snap,()=>true)).results[0]
  assert.ok(!r.text.includes('Zomer2026'));assert.ok(!r.text.includes('10.4.4.4'),'address categories have their own switch')
  assert.ok(Review.mandatory('SECRET')&&Review.locked('EMAIL')&&!Review.locked('USER'))
})
test('restore is exact after choices, also for numbers and emoji',()=>{
  const d=['😀 user=kvolkov {"user":1001,"n":[1]} host=srv-a1 😀 ip=10.0.0.1'],snap=CaseTools.analyze(d,[],{hybrid:false})
  for(const skip of [[],[0],[1],[0,1,2]])assert.equal(restore(CaseTools.finish(d,snap,{hybrid:false},[skip]).results[0]),d[0])
})
test('values left visible are reported as information, not as a leak',()=>{
  const snap=CaseTools.analyze(docs,[],options),r=CaseTools.finish(docs,snap,options,pick(snap,(s,v)=>v==='kvolkov')).results[0]
  assert.ok(r.findings.some(f=>f.severity==='info'&&f.type==='Left visible by reviewer'))
  assert.ok(!r.findings.some(f=>f.severity==='high'&&f.items.some(i=>r.text.slice(i.start,i.end)==='kvolkov')))
})
test('warnings name document, line and category but never a value',()=>{
  const r=run('line one\nCreds in ghz_aaaaaaaaaaaaaaaa1234',{keep:'ghz_aaaaaaaaaaaaaaaa1234'}).results[0],f=r.findings.find(x=>x.severity==='critical')
  assert.equal(f.items[0].line,2);assert.equal(r.status.state,'blocked');assert.equal(r.status.exportable,false);assert.ok(!JSON.stringify(r.findings).includes('ghz_'))
})
test('a correctly redacted header does not block the export',()=>{
  for(const s of ['curl -H "Authorization: Bearer abcdef0123456789abcdef" https://a.example/x','{"Authorization":"Basic dXNlcjpwYXNzd29yZA=="}',"-H 'Authorization: Bearer abcdef0123456789abcdef' -v"]){
    const r=run(s).results[0];assert.ok(r.text.includes('[REDACTED]'));assert.notEqual(r.status.state,'blocked',r.text)
  }
})
const cover=(lines,embedded,model)=>({lines,templates:new Set(['a']),embedded:{read:embedded,skipped:lines-embedded,failed:0},model:{read:model,skipped:lines-model,failed:0}})
const state=(c,m,findings=[],masked=1,more={})=>RunStatus.of(RunStatus.summary(c,{embedded:true,model:m,documents:1,...more}),findings,masked)
test('states tell missing, partial and intended browser use apart',()=>{
  const on={requested:true,available:true},w=severity=>[{severity,count:1}]
  assert.equal(state(cover(4,4,4),on).state,'ready')
  assert.equal(state(cover(4,4,3),{...on,stopped:'time-limit'}).state,'partial')
  assert.equal(state(cover(4,4,0),{requested:true,available:false}).state,'model-unavailable')
  assert.equal(state(cover(4,0,0),{requested:false}).state,'rules-only')
  const browser=state(cover(4,4,0),{requested:false});assert.equal(browser.state,'ready');assert.ok(browser.reasons.includes('browser-only'))
  assert.equal(state(cover(4,4,4),on,w('medium')).state,'review-required');assert.equal(state(cover(4,4,4),on,w('info')).state,'ready')
  assert.equal(state(cover(4,4,4),on,[],0).state,'review-required','nothing masked is no proof')
  assert.equal(state(cover(4,4,4),on,w('critical')).exportable,false);assert.equal(state(cover(4,4,4),on,[],1,{cancelled:true}).state,'cancelled')
  for(const s of [state(cover(4,4,3),on),state(cover(4,3,4),on),state(cover(4,4,0),{requested:true,available:false})]){assert.equal(s.complete,false);assert.notEqual(s.level,'ready')}
  assert.equal(state(cover(4,4,4),on).approval,'required')
})
test('coverage counts input lines, not templates',()=>{
  const text='10:00 user=a1b2c gezien\n'.repeat(500)+'\n\nandere regel\n',b=run(text,{hybrid:true})
  assert.equal(b.coverage.lines,501);assert.ok(b.coverage.templates<=3);assert.equal(b.coverage.embedded.read,501);assert.equal(b.coverage.embedded.percent,100)
})
test('segments cover every character once and never split a surrogate pair',()=>{
  for(const line of ['a'.repeat(9000),'😀'.repeat(4000),'woord '.repeat(3000),'['+'{"user":"x","n":1},'.repeat(900)+'{}]','{"a":"'+'é'.repeat(5000)+'"}']){
    const list=Segments.of(line);let at=0
    for(const s of list){assert.equal(s.from,at);at=s.to;assert.ok(s.start<=s.from&&s.end>=s.to);assert.ok(s.end-s.start<=Segments.limit+322);assert.ok(!/^[\uDC00-\uDFFF]|[\uD800-\uDBFF]$/.test(line.slice(s.start,s.end)))}
    assert.equal(at,line.length)
  }
})
test('a name on the border of two segments is masked once and completely',()=>{
  for(const n of [1960,2000,2030,2044,2048,2060]){
    const text='x '.repeat(n/2)+'Xyzzo Qwerfmans '+'y '.repeat(1500),plan=CaseTools.plan([text])
    const hits=plan.map(p=>{const a=p.line.indexOf('Xyzzo Qwerfmans');return a<0?[]:[{type:'PERSON',engine:'GLiNER',score:.95,detector:'ner',start:a,end:a+15}]})
    const r=CaseTools.process([text],[],{hybrid:true,answers:CaseTools.answered(plan,hits)}).results[0]
    assert.ok(!/Xyzzo|Qwerfmans/.test(r.text),'offset '+n);assert.equal(r.text.match(/\[PERSON_001\]/g).length,1)
  }
})
test('a failing model is retried once and then reported',async()=>{
  const plan=Array.from({length:100},(_,i)=>({key:'k'+i,line:'line '+i,slots:[]}))
  let n=0;let r=await ModelRun.run(plan,async l=>{if(++n===2)throw Error('once');return l.map(()=>[])});assert.equal(r.read,100);assert.equal(r.stopped,null)
  n=0;r=await ModelRun.run(plan,async l=>{if(++n>1)throw Error('gone');return l.map(()=>[])});assert.equal(r.read,32);assert.equal(r.stopped,'failed');assert.equal(r.unanswered.size,32)
  r=await ModelRun.run(plan,async l=>l.slice(1).map(()=>[]));assert.equal(r.read,0,'a short answer is no answer')
  n=0;r=await ModelRun.run(plan,async l=>{n++;return l.map(()=>[])},{stop:()=>n>=2});assert.equal(r.read,64);assert.equal(r.stopped,'user')
})
for(const mb of [1,5,20])test(`single-line JSON of ${mb} MiB is read completely and stays valid`,()=>{
  const one=i=>`{"time":"2026-12-04T10:00:00Z","userName":"medewerker${i%900}","ip":"10.${1+(i>>16&255)}.${i>>8&255}.${i&255}","event":4625,"note":"😀 login failed","x":null}`
  const list=[];for(let size=0,i=0;size<mb*1048576;i++){const s=one(i);list.push(s);size+=s.length+1}
  const text='['+list.join(',')+']',b=run(text,{hybrid:true}),r=b.results[0]
  assert.equal(JSON.parse(r.text).length,list.length);assert.equal(b.coverage.embedded.percent,100);assert.equal(b.coverage.embedded.failed,0);assert.ok(!/medewerker\d|"10\.\d/.test(r.text))
})
test('investigation context stays readable',()=>{
  const text=['TimeGenerated,DeviceName,AccountName,ActionType','2026-12-01T10:00:00Z,srv-a1,kvolkov,LogonSuccess'].join('\n')+'\nImage: C:\\Users\\kvolkov\\Downloads\\setup.exe EventID=4625 LogonType=3 dstport=443 proto=tcp action=deny\n{"operationName":"Microsoft.Compute/virtualMachines/delete","awsRegion":"eu-west-1","title":"Suspicious PowerShell command line"}'
  const out=run(text,{hybrid:true}).results[0].text
  for(const v of ['LogonSuccess','Downloads','setup.exe','4625','443','tcp','deny','eu-west-1','virtualMachines/delete','Suspicious PowerShell command line','2026-12-01T10:00:00Z'])assert.ok(out.includes(v),v+' missing in '+out)
})
// A stand-in for the local model that knows one name.
const oracle=name=>planned=>planned.map(p=>{const a=p.line.indexOf(name);return a<0?[]:[{type:'PERSON',engine:'GLiNER',score:.95,detector:'ner',start:a,end:a+name.length}]})
const packed=text=>{const j=JSON.stringify;return {plain:text,json:j({ts:1,message:text}),'json in json':j({log:j({message:text}),stream:'out'}),csv:'id,raw\n1,"'+text.replaceAll('"','""')+'"',lines:j({n:1,m:text})+'\n'+j({n:2,m:text})}}
test('an answer of the model is used in every container',()=>{
  const event='Account Name:\t\tjdboer\r\nWorkstation Name:\tLT-VELD-5\r\nMelding "uitval" opgenomen door Xyzzo Qwerfmans bij de balie'
  for(const [name,text] of Object.entries(packed(event))){
    const plan=CaseTools.plan([text]),b=CaseTools.process([text],[],{hybrid:true,answers:CaseTools.answered(plan,oracle('Xyzzo Qwerfmans')(plan)),model:{requested:true,available:true}})
    assert.equal(b.coverage.model.skipped,0,name);assert.ok(!/Xyzzo|Qwerf|jdboer/.test(b.results[0].text),name+': '+b.results[0].text)
    assert.equal(restore(b.results[0]),text)
  }
})
test('a credential that returns without its field name does not change the plan',()=>{
  const text='login user=pvos password=Herfst-Blad-88 ok\nHelpdesk noteert dat Herfst-Blad-88 door Xyzzo Qwerfmans is gedeeld'
  for(const [name,t] of Object.entries(packed(text))){
    const plan=CaseTools.plan([t]),answers=new Map(plan.map((p,i)=>[p.key,{slots:p.slots,hits:oracle('Xyzzo Qwerfmans')(plan)[i]}]))
    const b=CaseTools.process([t],[],{hybrid:true,answers,model:{requested:true,available:true}})
    assert.equal(b.coverage.model.skipped,0,name);assert.ok(!/Xyzzo|Herfst/.test(b.results[0].text),name+': '+b.results[0].text)
  }
})
test('a missing answer inside a message still counts as partial',()=>{
  const text=packed('Melding "uitval" opgenomen door iemand bij de balie\nTweede regel van dit bericht gaat over iets anders')['json in json'],plan=CaseTools.plan([text])
  const b=CaseTools.process([text],[],{hybrid:true,answers:CaseTools.answered(plan.slice(1),plan.slice(1).map(()=>[])),model:{requested:true,available:true}})
  assert.equal(b.status.state,'partial');assert.equal(b.coverage.model.read,0);assert.equal(b.coverage.lines,1)
})
