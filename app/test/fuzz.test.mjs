// Damaged logs with a fixed seed. Nothing may crash, restore must be exact and a choice
// may only change the chosen value.
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import {engine} from './engine.mjs'

const {CaseTools,LogMasker,Review}=engine,read=f=>JSON.parse(fs.readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('{+}',''))
let s=20261228;const rnd=()=>{s=(s+0x9E3779B9)>>>0;let z=s;z=Math.imul(z^z>>>16,0x21f0aaad);z=Math.imul(z^z>>>15,0x735a2d97);return((z^z>>>15)>>>0)/4294967296},int=n=>Math.floor(rnd()*n)
const logs=[...read('soc-cases.json').map(c=>c.log),...read('regression.json').map(c=>c.log)]
const odd=['\0','\u200b','\ud83d\ude00','\r\n','\t','"','\\','[USER_001]','[REDACTED]','<','&amp;','\u0301','%00','{','}',';','=','://','\\u0041','\\n','\ufeff','[[[[','\u202e','\u00e9']
const damage=x=>{for(let i=int(5);i>=0;i--){const a=int(x.length),b=a+int(40);x=[()=>x.slice(0,a)+x.slice(b),()=>x.slice(0,a)+odd[int(odd.length)]+x.slice(a),()=>x.slice(0,a)+x.slice(a,b).repeat(3)+x.slice(b),()=>x.slice(a)+x.slice(0,a)][int(4)]()}return x}

test('damaged logs, also inside JSON, never break an analysis, a choice or a restore',()=>{
  for(let run=0;run<600;run++){
    let log=damage(logs[int(logs.length)]).toWellFormed();const pack=rnd()
    if(pack<.4)log=JSON.stringify({time:1,message:log});if(pack<.15)log=JSON.stringify({log})
    const label='run '+run,snap=CaseTools.analyze([log],[],{hybrid:false}),all=CaseTools.finish([log],snap,{hybrid:false}).results[0]
    let expected='',at=0;for(const x of all.reviewSpans){expected+=log.slice(at,x.start)+(x.type==='SECRET'?'[REDACTED]':log.slice(x.start,x.end));at=x.end}
    assert.equal(LogMasker.restore(all.text,CaseTools.mapping(all)),expected+log.slice(at),label)
    const spans=snap.spans[0];if(!spans.length)continue
    const id=int(spans.length),x=spans[id],again=CaseTools.finish([log],snap,{hybrid:false},[[id]]).results[0]
    assert.deepEqual(again.reviewSpans.map(y=>y.start+y.label),all.reviewSpans.filter(y=>y.start!==x.start||Review.locked(x.type)).map(y=>y.start+y.label),label)
  }
})
