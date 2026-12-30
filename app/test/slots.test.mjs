// Names that follow from their place or their form, and terms of the same form that have to
// stay readable. Every value is made up for this file.
import test from 'node:test'
import assert from 'node:assert/strict'
import {engine,run} from './engine.mjs'
const {CaseTools,LogMasker,Roles,Slots}=engine
const view=text=>{const r=run(text,{hybrid:true}).results[0];return {r,flags:r.findings.filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>r.text.slice(i.start,i.end)))}}
const gone=(text,values)=>{const {r}=view(text);for(const v of values)assert.ok(!r.text.includes(v),v+' in '+r.text);assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),text);return r}
const seen=(text,values)=>{const {r,flags}=view(text);for(const v of values)assert.ok(!r.text.includes(v)||flags.some(f=>f.includes(v)||v.includes(f)),v+' without a warning in '+r.text)}
const quiet=text=>{const {r,flags}=view(text);assert.equal(r.text,text);assert.deepEqual(flags,[],text)}

test('someone who acts in a sentence is an account in any form',()=>{
  for(const v of ['704188','qx-4c1d7e','mvermond','t.vermond','vermond_t','hoeksma61','qzx_otter41'])for(const s of ['V signed in at velvet-harp-61 for the night','Loket: V tekende af namens de nachtploeg','Kast velvet-harp-61 is toegewezen aan V','verified V against larkspur.example','handled on velvet-harp-61 by V. Callback later','Geaccepteerd door V vanaf 192.0.2.7'])gone(s.replace('V',v),[v])
})
test('a machine behind a place, a word for a machine or an arrow is masked',()=>{
  for(const v of ['QX71-204','qx-4c1d7e','rv204otter','NQ42LARKSPUR','larkspur_sw5','rusty-anvil','B3.041','kelder-achter'])for(const s of ['Cabine V werd vrijgegeven','signed in at V for the audit','De terminal V meldt een storing','Mila Bos belde over V. Terugbellen','admit 704188 -> V (192.0.2.7)'])gone(s.replace('V',v),[v])
})
test('records without field names: codes are masked, the rest is pointed at',()=>{
  for(const sep of [' | ',' :: ',' / ',';','\t']){
    gone(['12:31','larkspur_sw5','qzx_otter41','192.0.2.7','queue_wait_ms','gesloten'].join(sep),['larkspur_sw5','qzx_otter41'])
    seen(['12:31','larkspur_sw5','704188','192.0.2.7','queue_wait_ms','gesloten'].join(sep),['704188'])
  }
  gone('27-04-2026 11:35/pauze gestart/m.vermond/larkspur_sw5/nightly-merge/00:12',['m.vermond','larkspur_sw5'])
})
test('a column that mixes names and numbers holds accounts',()=>{
  const rows=['mvermond','704188','t.vermond','vermond_q','58123'].map((u,i)=>['10:1'+i,'velvet-harp-6'+i,u,'gesloten','12'].join('|')).join('\n')
  gone(rows,['mvermond','704188','t.vermond','vermond_q','58123'])
})
test('lists that mix names and numbers keep valid JSON',()=>{
  for(const text of ['{"members":["mvermond",704188,"t.vermond"],"count":3}','{"m":"{\\"members\\":[\\"mvermond\\",704188]}"}']){const r=gone(text,['mvermond','704188']);JSON.parse(r.text)}
})
test('fields for signing in hold an account, whatever it is called',()=>{
  for(const k of ['login','whoami','authuser','db_login','aanlognaam','sessie_van'])for(const v of ['run_replica','svc-larkspur','dienst-planning'])gone(k+'="'+v+'" state=ok',[v])
  gone('Aangemeld als . . . . . . . . . : 704188',['704188'])
  for(const text of ['job=run_replica state=ok','queue=mail-retry-42 state=ok','triggered_by=nightly-sync state=ok'])quiet(text)
})
test('rooms, things in a building and made-up pairs are names, terms of that form are not',()=>{
  for(const v of ['B3.041','zaal-4.12','vloer2-r14','balie_scherm_2','gate_oost_4','koelkast12','depot-achter','larkspur-gw2','esx_larkspur','QX71-204','qx-4c1d7e'])assert.equal(Roles.formed(v),true,v)
  for(const v of ['queue-count-12','door-close-41','report_view_7','time-slot-4','batch.size.max','eu-west-1','req-4c1d7e','build-20418','step-01','TLS1.2','v12.41','sql_backup','cache_test_3','stage-2','line-count_9','clean-desk-2']){assert.equal(Roles.formed(v),false,v);assert.notEqual(Slots.kind(v),'made',v)}
  for(const v of ['rusty-anvil','blauwe-stoel','quiet_harbour'])assert.equal(Slots.kind(v),'made',v)
  for(const v of ['quiet-hours','rapid-deploy','silent-install','oude-versie'])assert.notEqual(Slots.kind(v),'made',v)
})
test('technical logs without anyone in them stay silent',()=>{
  for(const text of ['Module queue_wait_ms | component retry-count-64 | 704188 | 11 ms','{"metric":"queue.depth.max","job":"nightly-merge","bytes":704188}','[notice] nightly-merge imported 704188 rows from queue_history','<feature slug="retry-count-64" elapsed="704188"/>','Queue;Estimate;Type\n"queue_wait_ms";704188;"retry-count-64"',
    'Afgerond met resultaat retry-count-64. Regel QUEUE_DEPTH is actief.','Deploy queue-count-54\nAttempts: 6','secs=57617 rcvd=704188 dur=85868 freed=704188 passed=30810','2026-10-22 04:02:53 worker-pool-3 finished 704188 of 704190 items'])quiet(text)
})
test('repeated numbers follow the account, numbers of other things do not',()=>{
  const r=gone('[14:55] [704188] profile loaded for user 704188 on velvet-harp-61',['704188'])
  assert.equal(new Set(r.reviewSpans.filter(s=>s.type==='USER').map(s=>s.label)).size,1)
  assert.ok(view('user 58123 signed in, listening on port 58123').r.text.endsWith('port 58123'))
})
test('names in an address, in pairs of a name and a value, and joined to other values',()=>{
  gone('GET /till/close?terminal=larkspur_sw5&cashier=mvermond&receipts=68&total=704188',['larkspur_sw5','mvermond'])
  assert.ok(view('GET /till/close?terminal=larkspur_sw5&cashier=mvermond&receipts=68&total=704188').r.text.includes('total=704188'))
  gone('{"attributes":[{"name":"machine","value":"larkspur"},{"name":"borrower","value":"704188"}]}',['larkspur','704188'])
  gone('Link: sftp://larkspur.example/vault7',['larkspur.example'])
  gone('Mila Vermond (QVRM) belde over velvet-harp-61',['QVRM'])
  gone('<copy startedBy="mvermond"><source>larkspur_sw5</source><target>D:\\export\\larkspur_sw5_20260325\\menu.yaml</target></copy>',['larkspur_sw5'])
  gone('Mila Bos: larkspur_sw5.vermond.example is weer bereikbaar',['larkspur_sw5','vermond.example'])
})
test('the final check looks for the account or the machine that a record misses',()=>{
  // Text as it is after masking, so only the check can point at the value.
  const check=text=>engine.OutputCheck.run(text).filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>text.slice(i.start,i.end)))
  for(const [text,v] of [['12:31 | [HOST_001] | 704188 | [IP_001] | queue_wait_ms | gesloten','704188'],['2026-05-07 10:51:11|[HOST_001]|run-planning|scherm vergrendeld|x','run-planning'],['mvermond@[HOST_001]::nightly-merge','mvermond'],['update from larkspur ([IP_001]) denied','larkspur'],['[PERSON_001] (kvrm) signed the form','kvrm'],['kvermond   pts/4   [HOST_001]','kvermond']])assert.ok(check(text).includes(v),v+' in '+text+' gives '+check(text))
  for(const text of ['12:31 | [HOST_001] | [USER_001] | [IP_001] | queue_wait_ms | 704188','[HOST_001] nightly-merge finished 704188 rows in 12 s','{"host":"[HOST_001]","user":"[USER_001]","elapsed":704188,"estimate":58123}'])assert.deepEqual(check(text),[],text)
})
test('people and machines in fields and lists that name them in their own way',()=>{
  gone('<note><signedBy>kvermondt</signedBy><handheld>larkspur</handheld></note>',['kvermondt','larkspur'])
  gone('{"handledBy":"70418299","transcript":["70418299: good morning, how can I help?"]}',['70418299'])
  gone('{"group":"VPN-Users2","added":["tmp_larkspur","704188"],"removed":[],"changedBy":"mvermond"}',['tmp_larkspur','704188','mvermond'])
  gone('Raised by: mvermond\nSystems touched: larkspur, copper_belt_10\nRunbook: rollback-plan',['mvermond','larkspur','copper_belt_10'])
  gone('Vervanging: kvb',['kvb'])
  // The outcome per machine: here the names of the fields are the values.
  const {r}=view('{"startedBy":"mvermond","results":{"larkspur":"ok","copper-belt-7":"timeout","esx-66e31b":"ok"},"took_ms":812}')
  for(const v of ['larkspur','copper-belt-7','esx-66e31b','mvermond'])assert.ok(!r.text.includes(v),v+' in '+r.text)
  assert.equal(Object.values(JSON.parse(r.text).results).join(),'ok,timeout,ok')
  for(const text of ['{"checks":{"database":"ok","cache":"ok","queue_worker":"timeout"}}','{"checks":{"login-flow":"passed","checkout-flow":"failed","search-api":"passed"}}'])assert.equal(view(text).r.text,text)
})
test('someone who acts in the middle of a sentence is pointed at, a counted number is not',()=>{
  const at=text=>{const {r}=view(text);return r.findings.filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>r.text.slice(i.start,i.end)))}
  for(const text of ['De fout zit niet in de lezer, zoals 704188 eerst dacht.','An odd macro ran before 704188 blocked it.','Vanaf maandag tekent 704188 mee boven de 5.000 euro.'])assert.ok(at(text).includes('704188')||!view(text).r.text.includes('704188'),text)
  for(const text of ['The queue grew after 704188 test runs and before 70418 rows were read','De teller heeft 704188 bereikt, daarna 58123 regels verwerkt'])assert.deepEqual(at(text),[],text)
})
test('labels of an earlier run stay as they are',()=>{
  for(const text of ['{"results":{"[HOST_001]":"ok","[HOST_002]":"timeout"}}','user=[USER_001] host=[HOST_004] on [HOST_002]','2026-01-01 10:00:00 [HOST_001] sshd[12]: Accepted password for [USER_001] from [IP_001]'])assert.equal(view(text).r.text,text)
})
test('two spellings of one machine as names of fields do not block the output',()=>{
  for(const text of ['{"startedBy":"mvermond","results":{"SRV-LARK-01":"ok","srv-lark-01":"timeout","copper-belt-7":"ok"}}','{"startedBy":"mvermond","results":{"srv-lark-01":"ok","srv-lark-01.vermond.example":"timeout","copper-belt-7":"ok"}}']){
    const {r}=view(text);assert.doesNotThrow(()=>JSON.parse(r.text));assert.ok(!/lark|copper|mvermond/i.test(r.text),r.text)
    assert.equal(engine.LogMasker.restore(r.text,engine.CaseTools.mapping(r)),text)
  }
})
