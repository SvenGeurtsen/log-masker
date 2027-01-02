// Switches for addresses, numbers of devices and tickets, and the files that the command
// line writes next to the masked output. All values are made up.
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {engine,run} from './engine.mjs'
const {LogMasker,CaseTools,RunStatus}=engine,cli=fileURLToPath(new URL('../cli.mjs',import.meta.url))
const at=(text,options={},terms=[])=>{const b=run(text,{hybrid:true,...options},terms),r=b.results[0];assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),text);return {b,r,open:r.findings.filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>r.text.slice(i.start,i.end)))}}

// Every kind of range on its own, for IPv4 and for IPv6.
const ranges={PRIVATE:{v4:['10.1.2.3','172.16.4.5','192.168.7.8'],v6:['fd12:3456::1','fc00::9']},
  PUBLIC:{v4:['8.8.4.4','93.184.20.7'],v6:['2a02:a210::5','2606:4700::1111']},
  SPECIAL:{v4:['203.0.113.9','169.254.3.4','100.64.1.2','224.0.0.251'],v6:['fe80::1','ff02::1','2001:db8::7','ff02::1:3']}}
const notations=[v=>'src='+v+' dst='+v+' action=allow',v=>'{"src_ip":"'+v+'","host":"ws0412"}',v=>'host '+v+' answered',v=>'time;client;status\n10:00;'+v+';ok',v=>'Connection from '+v+' closed',v=>'hostname='+v+' user=jvermond']
test('an address that is left visible by its switch stays whole, and every other one is masked',()=>{
  for(const [off,own] of Object.entries(ranges))for(const family of ['v4','v6'])for(const value of own[family])for(const make of notations){
    const text=make(value),open=at(text,{[off]:false})
    assert.equal(open.r.text.split(value).length,text.split(value).length,off+' off: '+open.r.text)
    assert.deepEqual(open.open,[],off+' off gives a warning: '+open.r.text)
    for(const other of Object.keys(ranges))if(other!==off)assert.ok(!at(text,{[other]:false}).r.text.includes(value),other+' off shows '+value)
    const on=at(text);assert.ok(!on.r.text.includes(value),on.r.text);assert.ok(!/\[(?:HOST|USER)_\d+\]:/.test(on.r.text),on.r.text)
  }
})
test('an address right behind dots is an address, a version or an identifier is not',()=>{
  for(const [a,b] of [['192.0.2.18','203.0.113.192'],['10.0.0.1','10.0.0.9'],['2001:db8::7','2a02:a210::5']])for(const text of ['between '+a+'[ws.example]...'+b+'[peer.example]','range '+a+'...'+b,'range '+a+'..'+b+' added']){const r=at(text);assert.ok(!r.r.text.includes(a)&&!r.r.text.includes(b),r.r.text)}
  assert.ok(engine.OutputCheck.run('between [IP_001]...203.0.113.192[x]').some(f=>f.type==='IP address'))
  for(const text of ['oid .1.3.6.1.4.1.2021 value=7','version 1.2.3.4.5 started'])assert.equal(at(text).r.text,text)
})
test('a profile that leaves addresses visible can end without a reviewer',()=>{
  const vendor=Object.fromEntries('PUBLIC SPECIAL SERIAL GUID EVENT INSTANCE'.split(' ').map(k=>[k,false]))
  const {b,r}=at('src=fe80::1 dst=8.8.4.4 user=jvermond action=allow',vendor)
  assert.equal(r.text,'src=fe80::1 dst=8.8.4.4 user=[USER_001] action=allow')
  assert.equal(RunStatus.exitCode(b.status,{unattended:true,modelRequired:false}),0)
  // An address of a category that is on still gives a warning when it is readable.
  const check=(text,off)=>engine.OutputCheck.run(text,{off:t=>t===off}).filter(f=>f.severity!=='info').length
  assert.ok(check('dst=10.1.2.3','PUBLIC'));assert.ok(check('dst=8.8.4.4','PRIVATE'));assert.ok(!check('dst=8.8.4.4','PUBLIC'));assert.ok(check('dst=fd12:3456::1','SPECIAL'))
})
test('an address on the keep-visible list stays whole, and an own term in it is still masked',()=>{
  for(const v of ['fe80::1','fd12:3456::1','10.1.2.3'])assert.equal(at('src='+v+' action=allow',{keep:v}).r.text,'src='+v+' action=allow')
  assert.ok(!at('src=10.1.2.3 action=allow',{PRIVATE:false},['10.1.2.3']).r.text.includes('10.1.2.3'))
})
test('the number of a device, a ticket and a person is masked in every notation',()=>{
  const forms=(k,v)=>[JSON.stringify({[k]:v,status:'ok'}),k+'='+v+' user=jvermond',k+': '+v,'status;'+k+'\nok;'+v,'<unit '+k+'="'+v+'"/>','<unit><'+k+'>'+v+'</'+k+'></unit>',JSON.stringify({m:JSON.stringify({[k]:v})})]
  for(const k of ['serial_number','serialNumber','serienummer'])for(const v of ['013201001234','PBN7X02K41'])for(const text of forms(k,v))assert.ok(!at(text).r.text.includes(v),text+' -> '+at(text).r.text)
  for(const k of ['number','ticket','incident'])for(const v of ['INC0012345','CHG0044871'])for(const text of forms(k,v))assert.ok(!at(text).r.text.includes(v),text+' -> '+at(text).r.text)
  assert.ok(!at('number=INC0012345 user=jvermond\nZie INC0012345 voor details').r.text.includes('INC0012345'))
  for(const text of ['<collega nummer="507006">Mila Vermond</collega>','<collega nr="507006"><naam>Mila Vermond</naam></collega>','<employee number="507006"/>'])assert.ok(!at(text).r.text.includes('507006'),text)
})
test('numbers of things stay, and an uncertain serial number gives a warning',()=>{
  for(const text of ['<order nummer="507006">Mila Vermond</order>','<line number="12040">ok</line>','{"sequence_number":"8812331","status":"ok"}','{"build_number":"20261208","port_number":"8443"}','number=42881 user=jvermond','<error code="500123">timeout</error>']){const n=/\d{4,}/.exec(text)[0];assert.ok(at(text).r.text.includes(n),text+' -> '+at(text).r.text)}
  assert.deepEqual(at('serial=013201001234 user=jvermond').open,['013201001234']);assert.notEqual(at('serial=013201001234 user=jvermond').b.status.state,'ready')
  // The serial of a DNS zone is a date with a counter.
  assert.deepEqual(at('zone transfer serial=2026120801 status=ok').open,[])
})

test('a report or a list of names never replaces a file by accident',t=>{
  const d=fs.mkdtempSync(path.join(os.tmpdir(),'log masker side '));t.after(()=>fs.rmSync(d,{recursive:true,force:true}))
  const p=n=>path.join(d,n),input='host=ws0412 user=jvermond\n';let round=0
  fs.writeFileSync(p('a.log'),input);fs.writeFileSync(p('notes.txt'),'mine');fs.writeFileSync(p('keep.txt'),'8.8.8.8\n')
  const go=(...a)=>{const out=p('out'+round++);return {out,...spawnSync(process.execPath,[cli,'mask',p('a.log'),'--out',out,'--model','off',...a.map(x=>x.replace('OUT',out))],{encoding:'utf8',cwd:d})}}
  const refused=(r,why)=>{assert.equal(r.status,1,why+' '+r.stderr);assert.ok(!fs.existsSync(r.out)||!fs.readdirSync(r.out).length,why+' wrote output');assert.ok(!r.stderr.includes('notes.txt'))}
  for(const option of ['--report','--names']){
    refused(go(option,p('notes.txt')),option+' over a file')
    for(const force of [[],['--force']]){
      refused(go(option,p('a.log'),...force),option+' over the input')
      refused(go(option,'.'+path.sep+'a.log',...force),option+' over the input, written differently')
      refused(go(option,p('keep.txt'),'--keep',p('keep.txt'),...force),option+' over the list')
      refused(go(option,'OUT/masked-001.log',...force),option+' over the output')
      refused(go(option,d,...force),option+' is a folder')
    }
  }
  if(process.platform==='win32')refused(go('--report',p('A.LOG'),'--force'),'other letter case')
  refused(go('--names','OUT/names.json'),'names beside the output');refused(go('--report',p('x.json'),'--names',p('x.json')),'twice the same file')
  refused(go('--report',p('no/such/folder.json')),'missing folder')
  assert.equal(fs.readFileSync(p('notes.txt'),'utf8'),'mine');assert.equal(fs.readFileSync(p('a.log'),'utf8'),input);assert.equal(fs.readFileSync(p('keep.txt'),'utf8'),'8.8.8.8\n')
  // New files, a report beside the output, and replacing one on purpose.
  const fine=go('--report',p('r.json'),'--names',p('n.json'));assert.notEqual(fine.status,1,fine.stderr);assert.ok(JSON.parse(fs.readFileSync(p('r.json'),'utf8')).documents.length);assert.equal(JSON.parse(fs.readFileSync(p('n.json'),'utf8'))[0].file,'a.log')
  const beside=go('--report','OUT/report.json');assert.notEqual(beside.status,1,beside.stderr);assert.ok(fs.existsSync(path.join(beside.out,'report.json')))
  assert.notEqual(go('--report',p('r.json'),'--names',p('n.json'),'--force').status,1)
})
