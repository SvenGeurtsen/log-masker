// Names are recognized by their place: a field, a word in front, or other lines. Every
// rule here has a counterexample that must stay readable.
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import {engine,run,mask,restore} from './engine.mjs'
const {CaseTools,Roles,KnownSource}=engine
const check=(text,hidden,kept=[])=>{const r=mask(text);for(const v of hidden)assert.ok(!r.text.includes(v),v+' is readable in '+r.text);for(const v of kept)assert.ok(r.text.includes(v),v+' is missing in '+r.text);assert.equal(restore(r),text);return r}
const warned=(r,v)=>r.findings.some(f=>f.severity!=='info'&&f.items.some(i=>r.text.slice(i.start,i.end).includes(v)))

test('a field name is read by its last word, in every notation',()=>{
  for(const [text,...hidden] of [
    ['{"lastLoggedOnUser":"qvermond","affectedNode":"copper-fern-52"}','qvermond','copper-fern-52'],
    ['{"modified_by":"qvermond","sourceWorkstation":"copper-fern-52"}','qvermond','copper-fern-52'],
    ['<Job><RunAsUser>qvermond</RunAsUser><TargetMachine>copper-fern-52</TargetMachine></Job>','qvermond','copper-fern-52'],
    ['<entry operator="qvermond" node="copper-fern-52"/>','qvermond','copper-fern-52'],
    ['Attribute-List\nUser-Name = "qvermond"\nNAS-Identifier = copper-fern-52','qvermond','copper-fern-52'],
    ['approved-by: qvermond\nhost-name: copper-fern-52','qvermond','copper-fern-52'],
    ['Aangemaakt door : qvermond\nWerkplek : copper-fern-52','qvermond','copper-fern-52'],
    ['Assignee;Machine;Status\nqvermond;copper-fern-52;open','qvermond','copper-fern-52'],
    ['| Requester | Installed on | State |\n|---|---|---|\n| qvermond | copper-fern-52 | valid |','qvermond','copper-fern-52'],
    ['HOSTNAME          OPERATOR    STATUS\ncopper-fern-52    qvermond    running','qvermond','copper-fern-52'],
    ['tool run --user qvermond --node copper-fern-52','qvermond','copper-fern-52'],
    ['{"requestedBy":{"handle":"qvermond"},"hosts":["copper-fern-52","copper-fern-53"]}','qvermond','copper-fern-52','copper-fern-53']
  ])check(text,hidden)
})
test('fields that only look like an identity stay readable',()=>{
  const fields={user_agent:'agentx-42',user_type:'member-42',account_status:'locked-42',device_type:'switch-42',login_count:'burst-42',host_group:'ring-42',session_id:'sess-42',created_on:'phase-42',serverVersion:'build-42',machineModel:'series-42',
    operatorRole:'level-42',event_source:'module-42',nodeCount:'pool-42',userPolicy:'policy-42',job_name:'nightly-merge-42',rule:'block-list-42',profile:'kiosk-mode-42',queue:'mail-retry-42',component:'cache-loader-42',release:'patch-wave-42',blocked_by:'rule-42',hostRole:'role-42',userLocale:'locale-42',ownerType:'type-42'}
  assert.ok(Object.keys(fields).length>=20)
  for(const [k,v] of Object.entries(fields))for(const text of [JSON.stringify({[k]:v}),k+'='+v+' action=deny',`<e><${k}>${v}</${k}></e>`])check(text,[],[v])
})
test('ordinary words are a device where the text asks for one',()=>{
  for(const text of ['Restarted server velvet-harp-61 after the update.','De werkplek velvet-harp-61 is offline.','ssh to velvet-harp-61 failed','velvet-harp-61 (192.0.2.7) answers again','192.0.2.7 -> velvet-harp-61','{"host":"velvet-harp-61"}','https://velvet-harp-61:8443/status'])check(text,['velvet-harp-61'])
  check('Copy velvet-harp-61 ==> amber-tuba-62 done',['velvet-harp-61','amber-tuba-62'])
})
test('rules, jobs, releases, standards and interfaces keep their names',()=>{
  const terms='nightly-merge-61 block-list-7 tax-review-61 retention-7y exit-code-5 patch-wave-61 crypto-map-61 budget-2031 app-7.2.4-beta EAP-TTLS NTLMv2 AES-256-GCM RFC-9110 ORA-00054 HTTP-504 tomcat9 enp3s0 vlan120 ThinkPad-T14 permit-lan-to-wan-6'.split(' ')
  for(const t of terms)for(const text of [`Policy ${t} was changed at 10:15.`,`status=ok item=${t} src=192.0.2.8`,`De taak ${t} is klaar.`,`We run ${t} on every machine.`])check(text,[],[t])
})
test('a place that is known in one line counts in the others',()=>{
  // Column two and three have no header. The first rows show what they hold.
  check('10:01|sync|QRTWS0231|qvermond7|ok\n10:02|sync|QRTWS0244|pzwart31|ok\n10:03|sync|maple|juniper|ok'.replace('maple','larkspur'),['QRTWS0231','larkspur'])
  // An account follows from the name of a person in the same project.
  check('Contactpersoon: Quirine Vermond\nVolgens q.vermond is de map vol, qvermond belt terug',['Quirine','q.vermond','qvermond'])
})
test('the final check points at a name in a place, also when it is an ordinary word',()=>{
  const verify=text=>engine.OutputCheck.run(text).filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>text.slice(i.start,i.end)))
  for(const [text,value] of [['{"assignedNode":"velvet-harp-61"}','velvet-harp-61'],['operator=saffron','saffron'],['Dossier staat klaar op saffron.','saffron'],['10:01|[HOST_001]|a\n10:02|[HOST_002]|a\n10:03|saffron|a'.replace(/\|a/g,'|open|x'),'saffron'],['node [HOST_001] pulled by [USER_001]\nnode velvet-harp-61 pulled by [USER_002]','velvet-harp-61']])
    assert.ok(verify(text).includes(value),value+' has no warning in '+text+': '+verify(text))
  for(const text of ['job=nightly-merge-61 rule=block-list-7 state=ok','Policy tax-review-61 was changed.','[2031-01-04 10:00:00] exit-code-5 on enp3s0'])assert.deepEqual(verify(text),[],text)
})
test('a masked field or a field name gives no false warning',()=>{
  for(const text of ['{"user_agent":"agentx-42","device_type":"switch-42"}','queue/3 | PrintCompleted | owner=[USER_001] | client=[HOST_001] | pages=14','NAS-Identifier = "[HOST_001]"\nUser-Name = "[USER_001]"','Jan 27 07:53:41 [HOST_001] : %ASA-5-722051: Group <[ORG_001]> User <[USER_001]>'])
    assert.deepEqual(engine.OutputCheck.run(text).filter(f=>f.severity!=='info').map(f=>f.type),[],text)
})
test('an unknown source is never ready',()=>{
  const model={requested:true,available:true},state=text=>{const p=CaseTools.plan([text]),r=CaseTools.process([text],[],{hybrid:true,answers:CaseTools.answered(p,p.map(()=>[])),model});return r.status}
  for(const text of ['src=10.0.0.1 action=deny proto=tcp','{"user":"qvermond","src":"10.0.0.1","action":"allow","port":443}','Host;Status\nQRTWS0231;open']){const s=state(text);assert.equal(s.state,'ready',text+' '+s.reasons);assert.equal(engine.RunStatus.exitCode(s,{unattended:true}),0)}
  for(const text of ['src=10.0.0.1 Klant belde over een storing','{"src":"10.0.0.1","message":"Klant belde vanmorgen over een storing bij de balie"}','src=10.0.0.1 zorgpad=velvet','{"src":"10.0.0.1","glorp":"velvet"}']){const s=state(text);assert.ok(s.reasons.includes('unknown-source'),text);assert.notEqual(s.state,'ready');assert.equal(engine.RunStatus.exitCode(s,{unattended:true}),2)}
  // It is a reason, not a warning about a place.
  assert.equal(run('src=10.0.0.1 zorgpad=velvet').results[0].findings.length,0)
  assert.equal(KnownSource.firstUnknown('src=[IP_001] action=deny\nzomaar een zin'),2)
})
test('one device has one label in a project',()=>{
  const r=run(['{"deviceName":"QRTWS0231","action":"Reboot"}\nsrc=192.0.2.7 host=QRTWS0231 action=allow','Device Name: QRTWS0231'])
  const labels=new Set(r.results.flatMap(x=>x.reviewSpans.filter(s=>s.type!=='IP').map(s=>s.label)));assert.equal(labels.size,1,[...labels].join())
  // The same holds for an address in a name, and for a full name in two kinds of fields.
  for(const text of ['host=ip-10-0-7-31 src=10.0.7.31\nmelding van ip-10-0-7-31','{"host":"velvet.site2.example","domain":"velvet.site2.example"}'])assert.equal(new Set(run(text).results[0].reviewSpans.map(s=>s.label)).size,1,run(text).results[0].text)
  assert.ok(run('{"deviceName":"QRTWS0231"}').results[0].text.includes('[HOST_001]'))
  // A project that was saved with the other word for a device keeps its label.
  const old=run('host=QRTWS0231',{},[],{labels:[['FIREWALL/qrtws0231','[FIREWALL_004]']],networks:[],counters:[['FIREWALL_',4]]})
  assert.equal(old.results[0].text,'host=[FIREWALL_004]')
})
test('ordinary words in front of a name stay outside the label',()=>{
  const name='Quirine Vermond',text=`Verzoek ${name} is afgehandeld. Bij ${name} is alles klaar.`,p=CaseTools.plan([text])
  // The stand-in for the model takes one word too many.
  const hits=p.map(x=>[...x.line.matchAll(/(?:Verzoek|Bij) Quirine Vermond/g)].map(m=>({type:'PERSON',engine:'GLiNER',score:.9,detector:'ner',start:m.index,end:m.index+m[0].length})))
  assert.equal(CaseTools.process([text],[],{hybrid:true,answers:CaseTools.answered(p,hits)}).results[0].text,'Verzoek [PERSON_001] is afgehandeld. Bij [PERSON_001] is alles klaar.')
  const call=`Terugbelverzoek van ${name}. Status: open.`,q=CaseTools.plan([call]);
  // Another model may choose the type, the borders are what counts here.
  assert.match(CaseTools.process([call],[],{hybrid:true,answers:CaseTools.answered(q,q.map(x=>{const a=x.line.indexOf('Terug');return a<0?[]:[{type:'PERSON',engine:'GLiNER',score:.9,detector:'ner',start:a,end:x.line.indexOf('. Status')}]}))}).results[0].text,/^Terugbelverzoek van \[[A-Z]+_001\]\. Status: open\.$/)
  check('Aanvrager: Sem van de Graaf',['Sem','van de Graaf'])
})
test('a name made of log words is still a name where the text asks for one',()=>{
  // Each of these holds a word such as map, line or key, which also names things in a log.
  for(const v of ['velvet-map-61','map-velvet61','quilt-lane-west-14','srv614line','k3f91a2-71','k61820-71'])for(const text of [
    'SystemName;ResponsibleUser\n'+v+';qvermond','{"clientName":"'+v+'","ok":true}','client host '+v+', result ok','Aangemeld op computer '+v+'.','2026-03-16 07:25:10 '+v+' printd[215]: ready','DHCP lease 192.0.2.9 to 02:4d:c1:69:2e:26 ('+v+')'
  ])check(text,[v])
  for(const text of ['session for velvet61_map ended','account <velvet61_map> selected','{"event":{"kind":"x","user":{"id":"velvet61_map"}}}','sign-in name = "velvet61_map"','kassier velvet61_map'])check(text,['velvet61_map'])
  // The same places with a technical name.
  for(const v of ['cache-size-61','http_status_61','retry-count-3','signal_level_20','TLSv1.3','billrun-kw11'])for(const text of ['host='+'velvet-harp-61'+' code='+v,'gestart door '+v+' om 10:15','session for '+v+' ended','2026-03-16 07:25:10 '+v+' printd[215]: ready'])check(text,[],[v])
})
test('the final check points at a form that may be a name, and not at log terms',()=>{
  for(const [text,v] of [['trace of lane-614 is ready','lane-614'],['HMI[velvet9053] ack','velvet9053'],['batch 7 | quilted-map-61 | ok','quilted-map-61'],['WK vermond_q: camera uit','vermond_q'],['Overdracht: wachtwoord van rooster gereset','rooster'],
    ['Bericht van tvermond over de planning van morgen','tvermond'],['step -> walnut :: forced','walnut'],['Melding voor [ORG_001] Quilted Lane over de storing','Quilted Lane']]){
    const r=mask(text);assert.ok(!r.text.includes(v)||warned(r,v),v+' has no warning in '+r.text)}
  for(const text of ['step cache-size-61 took 4 ms on worker 3','upgrade to vpn-split-v4 done','TLSv1.3 and IKEv2 with AES-256-GCM','retry-count-3 | http_status_61 | delay','eu-west-1 is ready','E1353 AH01630 returned','the rights of the account are correct'])assert.deepEqual(mask(text).findings.filter(f=>f.severity!=='info').map(f=>f.type),[],text)
})
test('the name of an organization is masked as a whole',()=>{
  for(const [text,name] of [['Ticket voor Quilted Lane Consulting. Status open.','Quilted Lane Consulting'],['At Velvet Harp Partners the line is down','Velvet Harp Partners'],['Backup for Velvet Port School District failed','Velvet Port School District']])check(text,name.split(' '))
  for(const text of ['Windows Print Services started','Remote Desktop Services on port 3389','Overzicht voor Resource Group is klaar'])check(text,[],[text.match(/(?:\p{Lu}\p{L}+ )+(?:Services|Group)/u)[0]])
  check('Technicus Quirine Vermond meldt een storing',['Quirine','Vermond'],['Technicus'])
})
test('surname first, whole cells and numbers of accounts',()=>{
  for(const text of ['"Vermond, Quirine","open"','naam;status\nVermond, Quirine van den;actief','deur 4 >> Vermond, Quirine >> ok','<td>Vermond, Quirine</td>'])check(text,['Vermond','Quirine'])
  for(const text of ['volgens Vermond, Q.J. van den is alles klaar','{"member":"Vermond, Q."}','Order of De Vermond, Q. shares a device'])check(text,['Vermond'])
  check('Factuur voor Velvetharp Beveiliging b.v. klaar',['Velvetharp','b.v.'])
  for(const text of ['Warning, Critical','status;note\nBackup, Restore;ok','Windows, Office'])check(text,[],[text.match(/\p{Lu}\p{L}+, \p{Lu}\p{L}+/u)[0]])
  for(const [text,...hidden] of [['hal noord | pas ok | Quirine Vermond | open','Quirine','Vermond'],['{"account_id":2048176,"count":2048177}','2048176'],['VELVETAD\\204817 aangemeld','VELVETAD','204817'],
    ['account 204817 locked','204817'],['call from sip:4821@192.0.2.7 failed','4821'],['User [qvermond] from 192.0.2.7','qvermond'],['owner changed from quirine.vermond to velvetrelay-bot','quirine.vermond','velvetrelay-bot'],['afgedrukt door q_vermond','q_vermond']])check(text,hidden)
  for(const [text,v] of [['{"count":2048177,"size_bytes":4096000}','2048177'],['uid=100234 gid=100','100234'],['retry 204817 ms after request','204817'],['user limit 50000 reached','50000']])check(text,[],[v])
})
test('a hardware address without separators, and codes that only look like one',()=>{
  check('STA 3C5282A1B07F joined; {"hw":"3C5282A1B07E"}',['3C5282A1B07F','3C5282A1B07E'])
  for(const text of ['commit=3C5282A1B07F','sha256: 3C5282A1B07F','version 4C5282A1B07F','id=3C5282A1B07F','3c5282a1b07f'])check(text,[],[text.match(/[\da-fA-F]{12}/)[0]])
})
test('the engine holds no value of the test samples',()=>{
  const dir=new URL('../src/engine/',import.meta.url),skip=/^(?:weights|cnn|field-catalog|lexicon)\.js$/
  const words=new Set(fs.readdirSync(dir).filter(f=>f.endsWith('.js')&&!skip.test(f)).flatMap(f=>fs.readFileSync(new URL(f,dir),'utf8').match(/[\p{L}\d][\p{L}\d_.@-]*[\p{L}\d]/gu)))
  const values=JSON.parse(fs.readFileSync(new URL('./regression.json',import.meta.url))).flatMap(c=>c.expected).concat(JSON.parse(fs.readFileSync(new URL('./soc-cases.json',import.meta.url),'utf8').replaceAll('{+}','')).flatMap(c=>c.mask))
  assert.deepEqual([...new Set(values)].filter(v=>v.length>5&&/[A-Za-z]/.test(v)&&words.has(v)),[])
})
