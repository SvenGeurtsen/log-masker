// A table must stay the same table after masking. The reader in this file is written on its
// own, so a mistake in the engine cannot hide itself.
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {engine,run} from './engine.mjs'
import {maskFiles,parts} from '../cli.mjs'
const {CaseTools,LogFormats,LogMasker}=engine

// RFC 4180. Throws when a quote stands where none may be.
function read(text,sep=','){
  const rows=[];let row=[],i=0
  while(i<text.length){
    let v=''
    if(text[i]==='"'){
      for(i++;;){
        assert.ok(i<text.length,'a quoted cell does not end')
        if(text[i]!=='"')v+=text[i++]
        else if(text[i+1]==='"'){v+='"';i+=2}
        else{i++;break}
      }
      assert.ok(i>=text.length||text[i]===sep||text[i]==='\r'||text[i]==='\n','text behind a closing quote')
    }else while(i<text.length&&text[i]!==sep&&text[i]!=='\r'&&text[i]!=='\n'){assert.notEqual(text[i],'"','a quote inside an open cell');v+=text[i++]}
    row.push(v)
    if(text[i]===sep){i++;if(i===text.length)row.push('');continue}
    if(text[i]==='\r')i++
    if(text[i]==='\n')i++
    rows.push(row);row=[]
  }
  if(row.length)rows.push(row)
  return rows
}
const cell=v=>'"'+v.replaceAll('"','""')+'"'
const label=/\[[A-Z]+_\d+\]/
// secret: values that must disappear. kept: values that must stay.
function check(source,sep,secret,kept=[],options={}){
  const r=run(source,options).results[0],a=read(source,sep),b=read(r.text,sep)
  assert.equal(b.length,a.length,'rows in '+r.text)
  b.forEach((row,i)=>assert.equal(row.length,a[i].length,'cells in row '+(i+1)+' of '+r.text))
  for(const v of secret)assert.ok(!r.text.includes(v),v+' is readable in '+r.text)
  for(const v of kept)assert.ok(r.text.includes(v),v+' is missing in '+r.text)
  // A cell without one of the values is the same as before.
  a.forEach((row,i)=>row.forEach((v,k)=>{if(!secret.some(s=>v.includes(s)))assert.equal(b[i][k],v)}))
  assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),source)
  return b
}

test('the last value of a message in a cell leaves the closing quote alone',()=>{
  for(const nl of ['\n','\r\n'])for(const end of ['','\n','\r\n'])for(const sep of [',',';','\t']){
    const message=['Overdracht nightly-merge','Van: Quirine Vermond','E-mail: q.vermond@vlier.example','Werkplek: velvet-harp-61'].join(nl)
    const b=check(['code','detail'].join(sep)+'\r\n'+['OK',cell(message)].join(sep)+end,sep,['Quirine','Vermond','velvet-harp-61'],['nightly-merge'],{hybrid:true})
    assert.match(b[1][1],/Werkplek: \[HOST_\d+\]$/)
  }
})
test('every kind of value stays inside its cell',()=>{
  const rows=[['Naam','Systeem','Account','Adres','Kaart','Opmerking'],
    ['Quirine Vermond','velvet-harp-61','qvermond84','192.0.2.41','02:00:5e:10:20:30',''],
    ['','amber-tuba-62','','2001:db8::41','','zie "map" 7, regel 2'],
    ['Vermond, Quirine','velvet-harp-61.vlier.example','VLIER\\qvermond84','','','twee\nregels\n\nen "tekst"']]
  for(const sep of [',',';','\t'])for(const nl of ['\n','\r\n'])for(const all of [true,false]){
    const text=rows.map(r=>r.map(v=>all||/["\r\n,;\t]/.test(v)?cell(v):v).join(sep)).join(nl)
    check(text,sep,['Quirine','Vermond','velvet-harp-61','amber-tuba-62','qvermond84','192.0.2.41','2001:db8::41','02:00:5e:10:20:30'],['zie ','map','regel 2'],{hybrid:true})
  }
})
test('a table without a name in it does not change',()=>{
  for(const text of ['job,result,size\nnightly-merge,ok,81234\n"cache ""warm""",failed,12','taak;toelichting\nback-up;"klaar\nzonder fouten"\n'])assert.equal(run(text,{hybrid:true}).results[0].text,text)
})
test('letters outside ASCII, a byte order mark and an open last cell',()=>{
  check('\uFEFFsysteem;melding\r\nvelvet-harp-61;"Zoë belde \u{1F4E6}\nWerkplek: amber-tuba-62"',';',['velvet-harp-61','amber-tuba-62'],['\u{1F4E6}'])
  check('host,user,note\nvelvet-harp-61,qvermond84,',',',['velvet-harp-61','qvermond84'])
})
test('JSON in a table and a table in JSON stay readable on both levels',()=>{
  const inner=JSON.stringify({host:'velvet-harp-61',user:'qvermond84',account_id:70418832,state:'ok'})
  const r=run('time,event\n10:00,'+cell(inner)+'\n10:01,'+cell(inner)).results[0]
  for(const row of read(r.text).slice(1)){const o=JSON.parse(row[1]);assert.match(o.host,label);assert.match(o.user,label);assert.equal(o.state,'ok')}
  const table='code,detail\r\nOK,"Van: Quirine Vermond\nWerkplek: velvet-harp-61"\r\nOK,"Werkplek: amber-tuba-62"'
  for(let text=JSON.stringify({file:table}),depth=1;depth<4;depth++,text=JSON.stringify({file:text})){
    const out=run(text,{hybrid:true}).results[0];let o=out.text;for(let i=0;i<depth;i++)o=JSON.parse(o).file
    assert.equal(read(o).length,3,o);assert.ok(!/velvet|amber/.test(o),o);assert.equal(LogMasker.restore(out.text,CaseTools.mapping(out)),text)
  }
})
test('an output that lost its structure is refused, and the message holds no text of the file',()=>{
  const table='code,detail\nOK,"Werkplek: velvet-harp-61"\nOK,"Werkplek: amber-tuba-62"',refused=(a,b,kind,line)=>assert.throws(()=>LogFormats.validate(a,b),e=>e instanceof RangeError&&e.message.includes('the '+kind+' on line '+line)&&!/velvet|amber|HOST/.test(e.message))
  refused(table,table.replace('amber-tuba-62"','[HOST_001]'),'CSV',3)
  refused(table,table.replace('velvet-harp-61"','[HOST_001]'),'CSV',2)
  refused(table,table.replace('OK,','OK '),'CSV',2)
  refused('<a><host name="velvet-harp-61"/></a>','<a><host name="[HOST_001]/></a>','XML',1)
  refused('{"a":1}\n{"host":"velvet-harp-61"}','{"a":1}\n{"host":"[HOST_001]}','JSON',2)
  for(const [a,b] of [[table,table.replace('velvet-harp-61','[HOST_001]')],['a "b, c\nd','a [HOST_001], c\nd'],['<a>x</a>','<a>[HOST_001]</a>']])LogFormats.validate(a,b)
  // An own term that covers the border of a cell is cut there instead.
  const r=engine.CaseTools.process(['a,b\n"velvet","harp"'],['velvet","harp']).results[0];assert.deepEqual(read(r.text).map(x=>x.length),[2,2]);assert.ok(!/velvet|harp/.test(r.text))
})
test('files in parts keep the cells that span lines, alone and together',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'log masker tables '))
  try{
    const row=(i)=>'OK,'+cell('Melding '+i+'\nVan: qvermond84\nWerkplek: velvet-harp-61'),text='code,detail\r\n'+Array.from({length:120},(_,i)=>row(i)).join('\r\n'),files=[1,2,3].map(n=>path.join(dir,'f'+n+'.csv'))
    for(const f of files)fs.writeFileSync(f,text)
    // Every part ends between two rows.
    let whole='';for(const part of parts(files[0],700)){assert.equal((part.match(/"/g)||[]).length%2,0);whole+=part}
    assert.equal(whole,text)
    for(const [list,options] of [[files.slice(0,1),{}],[files,{}],[files.slice(0,1),{whole:0,size:700}],[files,{whole:0,size:700}]]){
      const out=path.join(dir,'out'),report=await maskFiles(list,out,{...options,force:true})
      assert.equal(report.documents.length,list.length)
      for(const d of report.documents){const o=fs.readFileSync(path.join(out,d.output),'utf8'),rows=read(o);assert.equal(rows.length,121);assert.ok(rows.every(r=>r.length===2));assert.ok(!/velvet|qvermond/.test(o))}
    }
  }finally{fs.rmSync(dir,{recursive:true,force:true})}
})
test('escapes of JSON in a cell and tags of XML are no part of a value',()=>{
  // "\nVerzonden" is a line break with a word, not the account nVerzonden of a domain.
  const mail='Van: Quirine Vermond\nVerzonden: 15 december 2026\nMap C:\\Users\\qvermond84> dir\nWerkplek: velvet-harp-61'
  for(const outer of [t=>t,t=>JSON.stringify({file:t}),t=>JSON.stringify({file:JSON.stringify({file:t})})]){
    const text=outer('time,raw\n10:00,'+cell(JSON.stringify({m:mail}))),r=run(text,{hybrid:true}).results[0]
    let o=r.text;while(o[0]==='{')o=JSON.parse(o).file
    const inner=JSON.parse(read(o)[1][1]).m
    assert.match(inner,/^Van: \[[A-Z]+_\d+\]\nVerzonden: 15 december 2026\nMap C:\\Users\\\[USER_\d+\]> dir\nWerkplek: \[HOST_\d+\]$/)
    assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),text)
  }
  for(const [xml,rest] of [['<m>user=qvermond84&amp;password=Zomer#2031</m>',/^<m>.*<\/m>$/],['<m host="velvet-harp-61" user="qvermond84"/>',/^<m host="\[HOST_\d+\]" user="\[USER_\d+\]"\/>$/]]){const r=run(xml,{hybrid:true}).results[0];assert.match(r.text,rest);assert.ok(!/Zomer|qvermond|velvet/.test(r.text),r.text)}
})
test('restore removes the quotes that masking added and no others',()=>{
  for(const text of ['{"account_id":70418832}','{"type":192.0.2.41"}}','{"account_id":70418832,"host":"velvet-harp-61"}','a,b\n1,'+cell('{"account_id":70418832}'),'a,b\n1,'+cell(JSON.stringify({m:'{"account_id":70418832}'})),JSON.stringify({m:'{"account_ids":[70418832,70418833]}'})]){
    const r=run(text).results[0];assert.ok(!/70418832|192\.0/.test(r.text),r.text);assert.equal(LogMasker.restore(r.text,CaseTools.mapping(r)),text)
  }
})
