// Accounts that are only a number, names with a word for a job in front, and what stands
// next to them: files, counters, ports, times and measurements.
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {engine,run} from './engine.mjs'
import {maskFiles} from '../cli.mjs'
const {RunStatus}=engine
const exit=b=>RunStatus.exitCode(b.status,{unattended:true,modelRequired:false})
const at=(text,options)=>{const r=run(text,options).results[0];return {r,flags:r.findings.filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>r.text.slice(i.start,i.end)))}}

test('a number in a field for someone who acts is masked, and a file keeps its name',()=>{
  for(const key of ['executor','EXECUTOR','task_executor','performedBy','performed-by','Performed By','uitvoerder','medewerkernr','staffNo','badge','afgehandeld_door','actor.id'])for(const value of ['704188','004188','70418832']){
    for(const text of [JSON.stringify({node_name:'velvet-harp-61',[key]:value,status:'ok',collector:'nightly-merge.log'}),JSON.stringify({m:JSON.stringify({[key]:value,collector:'nightly-merge.log'})}),
      key+'="'+value+'" collector=nightly-merge.log','collector;'+key+'\nnightly-merge.log;'+value]){
      const {r}=at(text);assert.ok(!r.text.includes(value),r.text);assert.ok(r.text.includes('nightly-merge.log'),r.text)
    }
    if(!value.startsWith('0')){const text='{"'+key+'":'+value+',"count":81234}',r=run(text).results[0];assert.match(String(Object.values(JSON.parse(r.text))[0]),/^\[USER_\d+\]$/);assert.equal(JSON.parse(r.text).count,81234)}
  }
})
test('counters, ports, times and measurements stay readable without a warning',()=>{
  for(const key of ['count','bytes_sent','sourcePort','duration_ms','pid','processId','queue_depth','file_size','rows','retry_count','offset','temperature','uptime','epoch','aantal','doorlooptijd','logid','threshold','user_count','lag'])
    for(const value of ['58123','704188'])for(const text of [JSON.stringify({[key]:value,status:'ok'}),'{"'+key+'":'+value+',"status":"ok"}',key+'='+value+' status=ok']){
      const {r,flags}=at(text);assert.ok(r.text.includes(value),r.text);assert.deepEqual(flags,[],text)
    }
})
test('a long number in a field that nobody knows is pointed at and never ends with code 0',()=>{
  // The names of these fields belong to no list.
  for(const key of ['zorvel','Blimfa','Quardlex'])for(const value of ['704188','58123']){
    for(const text of [JSON.stringify({host:'velvet-harp-61',[key]:value,status:'ok'}),'{"host":"velvet-harp-61","'+key+'":'+value+'}','host;'+key+';status\nvelvet-harp-61;'+value+';ok',JSON.stringify({m:JSON.stringify({host:'velvet-harp-61',[key]:value})})]){
      const b=run(text,{hybrid:true}),{r,flags}=at(text,{hybrid:true})
      assert.ok(!r.text.includes(value)||flags.includes(value),key+' has no warning in '+r.text)
      assert.notEqual(b.status.state,'ready',text);assert.equal(exit(b),2,text)
    }
  }
  // A known field explains its number, so this one can end without a reviewer.
  assert.equal(exit(run('{"host":"velvet-harp-61","count":"58123","status":"ok"}',{hybrid:true})),0)
})
test('an account with a word for a job in front is an account in its own field only',()=>{
  for(const text of ['operator=job-velvet-25 state=ok','{"requestedBy":{"id":"job-velvet-25"}}','<user>job-velvet-25</user>','task;owner\nnightly-merge;job-velvet-25'])assert.ok(!run(text).results[0].text.includes('job-velvet-25'),text)
  for(const text of ['job=nightly-merge-61 state=ok','triggered_by=nightly-merge state=ok','queue=mail-retry-42 state=ok']){const {r,flags}=at(text);assert.equal(r.text,text);assert.deepEqual(flags,[])}
})
test('a collector or a sensor can be a program or a machine',()=>{
  for(const v of ['nightly-merge.log','packet_loss_ms','cache-size-44','table_scan'])for(const key of ['collector','sensor','scanner'])assert.ok(at(JSON.stringify({[key]:v})).r.text.includes(v),key+' '+v)
  for(const v of ['velvet-harp-61','larkspur','QRTWS0231'])for(const key of ['collector','sensor','scanner'])assert.ok(!at(JSON.stringify({[key]:v})).r.text.includes(v),key+' '+v)
})
test('technical words written in any way get no warning, names in the same place do',()=>{
  const verify=text=>engine.OutputCheck.run(text).filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>text.slice(i.start,i.end)))
  for(const v of ['packet-loss-71','packet_loss_71','packetloss71','PACKET_LOSS_71','disk.usage.total','voorraadtelling-7','report-export.csv','queue_wait_ms'])for(const text of ['Onderwerp '+v+'.','step '+v+' ended','[USER_001] | '+v+' | ok'])assert.deepEqual(verify(text),[],text)
  for(const v of ['velvet-harp-61','velvet_harp61','harp-44-velvet','larkspur'])for(const text of ['Onderwerp '+v+'.','[USER_001] | '+v+' | ok'])assert.deepEqual(verify(text),[v],text)
})
test('a warning points at the exact characters behind labels, letters outside ASCII and escapes',()=>{
  // The value is unknown to every rule of the detection, so only the check can point at it.
  const value='704188',line='{"host":"velvet-harp-61","naam":"Zoë \u{1F4E6}","zorvel":"'+value+'"}'
  for(let depth=0,text='eerste regel ok\n'+line;depth<4;depth++,text=JSON.stringify({m:text})){
    const r=run(text).results[0];if(!r.text.includes(value))continue
    const items=r.findings.filter(f=>f.severity!=='info').flatMap(f=>f.items),hit=items.find(i=>r.text.slice(i.start,i.end)===value)
    assert.ok(hit,'depth '+depth+' '+r.text);assert.equal(hit.start,r.text.indexOf(value));assert.equal(hit.line,depth?1:2)
  }
})
test('the report of the command line gives the file, the line and the column of a warning',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'log masker places '))
  try{
    const value='704188',text='time;host;zorvel;note\r\n'+Array.from({length:60},(_,i)=>'10:'+(10+i%50)+';velvet-harp-61;'+(i===37?value:'12')+';"\u{1F4E6} Zoë\nregel twee"').join('\r\n'),files=['a','b'].map(n=>path.join(dir,n+'.csv'))
    for(const f of files)fs.writeFileSync(f,text)
    for(const options of [{},{whole:0,size:600}]){
      const out=path.join(dir,'out'),report=await maskFiles(files,out,{...options,force:true,unattended:true})
      assert.equal(report.exitCode,2)
      for(const d of report.documents){
        const lines=fs.readFileSync(path.join(out,d.output),'utf8').split('\n'),places=d.findings.filter(f=>f.severity!=='info').flatMap(f=>f.places.map(p=>({...p,severity:f.severity})))
        const hit=places.find(p=>lines[p.line-1].slice(p.column-1,p.column-1+p.length)===value)
        assert.ok(hit,JSON.stringify(places));assert.equal(hit.severity,'medium')
      }
      assert.ok(!JSON.stringify(report).includes(value))
    }
  }finally{fs.rmSync(dir,{recursive:true,force:true})}
})
