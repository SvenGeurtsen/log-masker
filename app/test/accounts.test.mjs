// Accounts that are only a number inside an object or in a sentence, what looks like them,
// and the names of columns. Every value here is made up for this file.
import test from 'node:test'
import assert from 'node:assert/strict'
import {engine,run} from './engine.mjs'
const {CaseTools,LogMasker,RunStatus}=engine
const exit=b=>RunStatus.exitCode(b.status,{unattended:true,modelRequired:false})
// Both ways of working: with the answers of a model that found nothing, and without a model.
const modes=[{hybrid:true},{hybrid:true,answers:new Map(),model:{requested:true,available:true,stopped:null}}]
const view=(text,options=modes[0])=>{const b=run(text,options),r=b.results[0];return {b,r,exit:exit(b),flags:r.findings.filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>r.text.slice(i.start,i.end)))}}
const back=(text,r)=>assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),text)
// Every string on every level of a JSON text, and that text itself.
const inner=v=>typeof v==='string'&&/^\s*[{[]/.test(v)?inner(JSON.parse(v)):v

test('a number in an object about a person is the account of that person',()=>{
  const outers=['assignee','requester','approvedBy','Medewerker','caller','handler_user'],keys=['alias','handle','ref','key','id','code','number'],numbers=['704188','70418832','48213']
  outers.forEach((outer,i)=>keys.forEach((key,k)=>{
    const value=numbers[(i+k)%3],event={[outer]:{[key]:Number(value),email:'q.vermond@larkspur.example'},stage:'nightly-merge'}
    const forms=[[event,x=>x[outer][key]],[{...event,[outer]:{[key]:value}},x=>x[outer][key]],[{[outer]:{profile:{[key]:Number(value)}}},x=>x[outer].profile[key]],[{rows:[event,{...event,[outer]:{[key]:Number(value)+1}}]},x=>x.rows[1][outer][key]]]
    const [doc,get]=forms[(i+2*k)%4],depth=(i+k)%3
    let text=JSON.stringify(doc);for(let n=0;n<depth;n++)text=JSON.stringify({m:text,n:1})
    const {r}=view(text);assert.ok(!r.text.includes(value),outer+'.'+key+' '+r.text)
    let x=JSON.parse(r.text);for(let n=0;n<depth;n++)x=inner(x.m)
    assert.match(String(get(x)),/^\[USER_\d+\]$/,r.text);back(text,r)
  }))
  // Zeros in front, in a list, in both ways of working.
  for(const mode of modes)for(const text of ['{"assignee":{"alias":"004188"},"stage":"nightly-merge"}','{"assignees":[{"alias":704188},{"alias":"004188"}]}']){const {r,exit}=view(text,mode);assert.ok(!/4188/.test(r.text),r.text);back(text,r);assert.ok([0,2,5].includes(exit))}
})
test('a number in an object about a thing stays readable without a warning',()=>{
  for(const outer of ['metric','queue','config','job','index','disk','template'])for(const key of ['alias','ref','key','id','code','number']){
    const text=JSON.stringify({host:'velvet-harp-61',[outer]:{[key]:704188},status:'ok'}),{r,flags}=view(text)
    assert.ok(r.text.includes('704188'),r.text);assert.deepEqual(flags,[],text)
  }
})
test('a number that receives something in a sentence is an account',()=>{
  const say=['Kast velvet-harp-61 toegewezen aan N','Scanner velvet-harp-61 is uitgeleend aan N.','Sleutel van velvet-harp-61 overgedragen aan N, retour morgen','Melding doorgezet naar N','Unit velvet-harp-61 assigned to N','The badge was handed over to N (day shift)','Case escalated to N','Ticket 88 reassigned to: N',
    'Laptop returned by N','N signed in at velvet-harp-61','Dienst nightly-merge: N tekende af','N logde in op velvet-harp-61 en vertrok','Pakket is door N verwerkt op velvet-harp-61','gestart door N; klaar']
  for(const mode of modes)for(const s of say)for(const value of ['704188','70418832','004188','48213'])for(const text of [s.replace('N',value),JSON.stringify({message:s.replace('N',value),setting:'nightly-merge'}),JSON.stringify({m:JSON.stringify({message:s.replace('N',value)})})]){
    const {r}=view(text,mode);assert.ok(!r.text.includes(value),r.text);back(text,r)
  }
  // More than one, the same one again, and next to a value that was masked before.
  for(const text of ['Toegewezen aan 704188 en 704199, daarna 704188 weer','[HOST_001] assigned to 704188, [HOST_002] assigned to 704199']){const {r}=view(text);assert.ok(!/7041\d\d/.test(r.text),r.text);back(text,r)}
})
test('numbers of things, amounts and times in the same sentences stay readable',()=>{
  for(const text of ['Order toegewezen aan werkbon 704188','Case linked to ticket 704188','Limit raised to 704188 bytes','Buffer set to 70418','Export assigned to job 704188','Verplaatst naar map 704188','Timeout verhoogd naar 70418 ms','Listening on port 58123','process 70418 started by nightly-merge',
    'Imported 704188 rows from nightly-merge','Records: 704188 created, 12 failed','704188 bytes sent','704188 regels verwerkt in 11 ms','Reduced by 70418 to 12','Moved on 20270614 to nightly-merge','Copied to 1700000000','pid 70418 exited','Volgnummer 704188 is klaar']){
    const {r,flags}=view(text);assert.equal(r.text,text);assert.deepEqual(flags,[],text)
  }
})
test('an unexplained number next to masked values never ends with code 0',()=>{
  for(const text of ['{"message":"Balie velvet-harp-61 en 704188","user":"mbos"}','{"message":"kast 12 voor 704188 klaar","host":"velvet-harp-61"}','{"zorvel":{"alias":704188},"user":"mbos"}'])for(const mode of modes){
    const {b,r,exit,flags}=view(text,mode);if(!r.text.includes('704188'))continue
    assert.notEqual(b.status.state,'ready',text);assert.notEqual(exit,0,text)
  }
  // Without anything unexplained such a log still ends well.
  for(const text of ['{"message":"backup ready","host":"velvet-harp-61","count":58123}','{"metric":{"alias":704188},"user":"mbos"}'])assert.equal(view(text).exit,0,text)
})
test('the names of columns stay as they are, whatever they are called',()=>{
  const names=['CreatedBy','HandledBy','LastSeenOn','Owner','Host','OperatorName','AssignedTo','ServerName','UserName','Company','CheckedOutBy','aangemaakt door']
  const values={CreatedBy:'mbos12',HandledBy:'704188',LastSeenOn:'velvet-harp-61',Owner:'Quirine Vermond',Host:'larkspur',OperatorName:'Mila Vermond',AssignedTo:'qvermond',ServerName:'QRTWS0231',UserName:'tvermond',Company:'Vlierzoom Advies BV',CheckedOutBy:'svc_larkspur','aangemaakt door':'vermond_q'}
  for(const sep of [',',';','\t','|'])for(let k=0;k<names.length;k++){
    const own=[0,1,2,3].map(i=>names[(k+i*5)%names.length]),head=[...new Set([...own,'Process'])],row=head.map(n=>values[n]||'nightly-merge')
    for(const quote of [v=>v,v=>'"'+v+'"'])for(const lines of [[head.map(quote).join(sep),row.map(quote).join(sep)],[head.map(quote).join(sep),row.map(quote).join(sep),head.map(quote).join(sep),row.map(quote).join(sep)],[head.map(quote).join(sep),row.map(v=>v==='nightly-merge'?'"nightly-merge\nsecond line"':quote(v)).join(sep)]]){
      const text=lines.join('\n'),{r}=view(text),out=r.text.split('\n')
      assert.equal(out[0],lines[0],text);if(lines.length===4)assert.equal(out[2],lines[2],text)
      for(const n of head)if(values[n])assert.ok(!r.text.split('\n').slice(1).join('\n').includes(values[n]),n+' '+r.text)
      back(text,r)
      const pack=[t=>JSON.stringify({event:t}),t=>JSON.stringify({body:JSON.stringify({event:t})}),t=>'code,detail\r\nOK,"'+t.replaceAll('"','""')+'"'][k%3],open=[t=>JSON.parse(t).event,t=>JSON.parse(JSON.parse(t).body).event,t=>t.slice(17,-1).replaceAll('""','"')][k%3]
      if(sep===[',',';','\t','|'][k%4]){const w=pack(text),x=view(w).r;assert.equal(open(x.text).split('\n')[0],lines[0],w);back(w,x)}
    }
  }
  // Without a header the first row holds values.
  const text='Quirine Vermond\tq.vermond\tvelvet-harp-61\tVlierzoom Advies BV\nMila Bos\tm.bos\tvelvet-harp-62\tVlierzoom Advies BV',{r}=view(text)
  for(const v of ['Vermond','q.vermond','velvet-harp-61','Vlierzoom'])assert.ok(!r.text.includes(v),r.text)
})
test('names of columns stay readable with every separator, in every order and in every packing',()=>{
  const cell={Owner:'Mila Vermond',CreatedBy:'704188',Host:'velvet-harp-61',Company:'Vlierzoom Advies BV',Process:'delay-limit.ini'},names=Object.keys(cell)
  const packs={plain:[t=>t,t=>t],json:[t=>JSON.stringify({event:t}),t=>JSON.parse(t).event],nested:[t=>JSON.stringify({body:JSON.stringify({event:t,ok:true})}),t=>JSON.parse(JSON.parse(t).body).event],cell:[t=>'code,detail\r\nOK,"'+t+'"',t=>t.slice(17,-1)],deep:[t=>JSON.stringify({a:JSON.stringify({body:JSON.stringify({event:t})})}),t=>JSON.parse(JSON.parse(JSON.parse(t).a).body).event]}
  for(let k=0;k<names.length;k++){
    const order=[...names.slice(k),...names.slice(0,k)]
    for(const sep of [',',';','\t','|'])for(const [how,[pack,open]] of Object.entries(packs)){
      const text=order.join(sep)+'\n'+order.map(n=>cell[n]).join(sep),whole=pack(text),{r}=view(whole)
      assert.equal(open(r.text).split('\n')[0],order.join(sep),how+' '+JSON.stringify(sep))
      for(const n of ['Owner','CreatedBy','Host','Company'])assert.ok(!r.text.includes(cell[n]),how+' '+n+' '+r.text)
      back(whole,r)
    }
  }
})
