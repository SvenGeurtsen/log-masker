// The status of a table may not depend on the order of its columns, and JSON inside JSON
// must stay readable after masking, on every level.
import test from 'node:test'
import fs from 'node:fs'
import assert from 'node:assert/strict'
import {engine,run} from './engine.mjs'
const {CaseTools,KnownSource,LogFormats,LogMasker,RunStatus}=engine

const orders=n=>n===1?[[0]]:orders(n-1).flatMap(o=>Array.from({length:n},(_,i)=>[...o.slice(0,i),n-1,...o.slice(i)]))
test('the order of columns changes no status and no exit code',()=>{
  // The value in the first column is no name for the rules, whatever they learn later.
  const names=['Relaisnaam','ResponsibleUser','Result','Bijzonderheid'],cells=['oude eik achter','qvermond84','cache-size-44','zie envelop']
  for(const sep of [';',',','\t'])for(const quote of ['','"']){
    const states=new Set()
    for(const o of orders(4)){
      const b=run(o.map(i=>names[i]).join(sep)+'\r\n'+o.map(i=>quote+cells[i]+quote).join(sep),{hybrid:true}),text=b.results[0].text
      assert.ok(!text.includes('qvermond84'),text)
      states.add(b.status.state+' '+RunStatus.exitCode(b.status,{unattended:true,modelRequired:false})+' '+b.results[0].unknownLine)
    }
    assert.deepEqual([...states],['review-required 2 1'],sep+quote)
  }
})
test('an explained value explains nothing around it',()=>{
  for(const text of [
    'SystemName;ResponsibleUser\nzoldertrap;[USER_001]',
    'ResponsibleUser;SystemName\n[USER_001];zoldertrap',
    '{"user":{"alias":"zoldertrap","name":"[USER_001]"}}',
    '{"users":["zoldertrap","[USER_001]"]}',
    '<item user="zoldertrap" name="[USER_001]"/>',
    'user zoldertrap status=ok'
  ])assert.equal(KnownSource.firstUnknown(text),/\n/.test(text)?2:1,text)
  for(const text of ['host,user\n[HOST_001],[USER_001]','{"user":{"id":7,"name":"[USER_001]"}}','{"users":["[USER_001]","[USER_002]"]}','<Data Name="TargetUserName">[USER_001]</Data>','status=ok src=[IP_001]'])assert.equal(KnownSource.firstUnknown(text),0,text)
  // A message in a cell that starts on the line of another cell.
  assert.equal(KnownSource.firstUnknown('sequence,message\n442,"agent.name: port-614\nuser.name: [USER_001]"'),2)
  // The header of a table is judged itself.
  assert.equal(KnownSource.firstUnknown('host,zoldertrap,count\n[HOST_001],12,3'),1)
})
test('a label with a rest of the name behind it is no explained text',()=>{
  for(const text of ['host=[HOST_001]-78 status=ok','user=j[USER_001] status=ok','user=[USER_001]son status=ok'])assert.equal(KnownSource.firstUnknown(text),1,text)
  for(const text of ['host=[HOST_001] status=ok','src=[IP_001]:443 status=ok'])assert.equal(KnownSource.firstUnknown(text),0,text)
})

const wrap=(text,depth)=>{let s=text;for(let i=0;i<depth;i++)s=JSON.stringify(i%2?{body:s,sequence:i}:{message:s});return s}
const open=(s,depth)=>{for(let i=depth;i>0;i--){const o=JSON.parse(s);s=o.body??o.message}return s}
test('JSON inside JSON stays readable on every level',()=>{
  for(const message of [
    'station="velvet-harp-61" associated_user="qvermond84" policy="trace_setting_5"',
    'RADIUS accounting\nCalling-Station-Id = "velvet-harp-61"\nUser-Name = "qvermond84"\nClass = "trace_setting_5"',
    '<record machine="velvet-harp-61" actor="qvermond84" status="trace_setting_5" peer="192.0.2.34"/>',
    'login VELVET\\qvermond84 from C:\\Users\\qvermond84\\Desktop\\nota.txt on \\\\velvet-harp-61\\share',
    'Computer: velvet-harp-61\nUser: qvermond84','user = "qvermond84"\\','password="Zomer!7\\" user="qvermond84"'
  ])for(let depth=1;depth<5;depth++){
    const log=wrap(message,depth),r=run(log).results[0],inner=open(r.text,depth)
    assert.equal(typeof inner,'string');assert.ok(!r.text.includes('qvermond84'),r.text)
    if(!r.reviewSpans.some(s=>s.type==='SECRET'))assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),log)
  }
})
test('a number without quotes gets a label that keeps nested JSON valid',()=>{
  for(let depth=0;depth<4;depth++){
    const log=wrap('{"account_id":"x","user":70418832,"host":"velvet-harp-61","count":5}',depth),r=run(log).results[0]
    const o=JSON.parse(open(r.text,depth));assert.match(String(o.user),/^\[USER_\d+\]$/);assert.equal(o.count,5)
    assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),log)
    const file=LogMasker.pack({text:r.text,mapping:CaseTools.mapping(r)});assert.equal(LogMasker.unpack(r.text,file),log)
  }
})
test('no border of a mask falls inside an escape, at random places',()=>{
  let seed=20261229;const rnd=n=>{seed=(seed*1103515245+12345)&0x7fffffff;return Math.floor(seed/0x80000000*n)}
  const parts=['"','\\','\n','\t','é','qvermond','=',' ','{','}','[',']',':',',','61','/','\u2028','-'],pick=a=>a[rnd(a.length)]
  for(let n=0;n<400;n++){
    const depth=1+rnd(4),log=wrap('QQ'+Array.from({length:4+rnd(24)},()=>pick(parts)).join('')+'ZZ',depth),escapes=LogFormats.escapes(log)
    const at=log.indexOf('QQ')+2,end=log.indexOf('ZZ')
    for(let k=0;k<20;k++){
      const start=at+rnd(end-at),span={start,end:start+1+rnd(Math.min(24,end-start))},quote=escapes.quote(span.start,span.end)
      if(quote>=0)span.end=quote;if(span.start>=span.end||!escapes.fit(span))continue
      assert.ok(escapes.depth(span.start)>=depth-1)
      const text=log.slice(0,span.start)+'[USER_001]'+log.slice(span.end)
      assert.doesNotThrow(()=>open(text,depth),JSON.stringify({log,cut:log.slice(span.start,span.end),text}))
    }
  }
})
test('a mask that breaks an inner text is refused',()=>{
  const log=wrap('user = "qvermond84"',2)
  assert.throws(()=>LogFormats.validate(log,log.replace('\\\\\\"qvermond84','[USER_001]\\"')),/JSON/)
  assert.doesNotThrow(()=>LogFormats.validate(log,log.replace('qvermond84','[USER_001]')))
  // Text that was no JSON before is not held to it.
  assert.doesNotThrow(()=>LogFormats.validate('{"a":"{\\"x"}','{"a":"[USER_001]"}'))
})
test('letters with a diacritic belong to the name',()=>{
  for(const text of ['user=tomáš.novák action=login','login for zoë84 failed','Owner: søren.kjær\nHost: velvet-harp-61','Gebruiker andré_41 meldt zich','contact jürgen.weiß@velvet.example']){
    const r=run(text).results[0];assert.ok(!/tomá|novák|zoë|søren|kjær|andré|jürgen|weiß/.test(r.text),r.text);assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),text)
  }
  // The list of values that stay visible compares the text as it was written.
  assert.ok(run('user=tomáš.novák',{keep:'tomáš.novák'}).results[0].text.includes('tomáš.novák'))
})
test('long lines without a break do not take quadratic time',()=>{
  // The limit is wide, a quadratic pattern needs minutes for these lines.
  for(const line of ['A'+'a'.repeat(100000)+' x','Aa'.repeat(50000)+', B','aaaa: '.repeat(16000),'aaa-'.repeat(25000),'Vermond, '.repeat(11000),JSON.stringify(Array.from({length:5000},(_,i)=>({b:JSON.stringify({user:70418832+i})})))]){
    const start=performance.now();run(line);assert.ok(performance.now()-start<20000,line.slice(0,12)+' '+Math.round(performance.now()-start)+' ms')
  }
})
test('lines are read without a pattern, so one very long line cannot fail',()=>{
  const {Lines}=engine,plain=x=>[...x].map(m=>[m.index,m[0]])
  for(const text of ['','a','\n','\r\n\r\n','a\nb','a\r\nb\r\n','\n\na\r\rb\u2028c\n','\u2028x\u2028\u2028y','one\ntwo\r\n\r\nthree\u2028four'])for(const wide of [false,true])assert.deepEqual(plain(Lines.all(text,wide)),plain(text.matchAll(wide?/[^\r\n\u2028]+/g:/[^\r\n]+/g)),JSON.stringify(text)+wide)
  // After a lot of work V8 no longer optimizes a pattern and [^\r\n]+ then fails above 16 million characters.
  const folder=new URL('../src/engine/',import.meta.url)
  for(const f of fs.readdirSync(folder))assert.ok(!/(?:text|source|original)\.matchAll\(\/\[\^\\r\\n(?:\\u2028)?\][+*]\/g\)/.test(fs.readFileSync(new URL(f,folder),'utf8')),f)
})
