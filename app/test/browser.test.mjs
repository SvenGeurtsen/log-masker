// The real page in a real browser, without extra packages. Needs Chrome, Chromium or Edge.
// Skipped when none is installed, unless REQUIRE_BROWSER is set as in CI.
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import {spawn} from 'node:child_process'
import {pathToFileURL} from 'node:url'
const page=new URL('../Log-Masker.html',import.meta.url)
const places=process.env.BROWSER?[process.env.BROWSER]:['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe','C:/Program Files/Google/Chrome/Application/chrome.exe','/usr/bin/google-chrome','/usr/bin/chromium','/usr/bin/chromium-browser','/Applications/Google Chrome.app/Contents/MacOS/Google Chrome','/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge']
const browser=places.find(f=>fs.existsSync(f)),skip=browser||process.env.REQUIRE_BROWSER?false:'no browser found'
const wait=ms=>new Promise(r=>setTimeout(r,ms))
// Stands in for the local model. mode: ok, gone, second (fails after the first request), slow.
const model={mode:'ok',calls:0,names:/Qorvath Lumix|mqorv/g}
let server,origin,proc,ws,profile,n=0;const pending=new Map(),errors=[]
const cmd=(method,params={})=>new Promise(r=>{pending.set(++n,r);ws.send(JSON.stringify({id:n,method,params}))})
const ev=async x=>{const r=await cmd('Runtime.evaluate',{expression:x,awaitPromise:true,returnByValue:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.exception?.description);return r.result.value}
const until=async(x,ms=30000)=>{for(const end=Date.now()+ms;Date.now()<end;await wait(60))if(await ev(x))return;throw Error('Timeout: '+x)}
test.before(async()=>{
  if(!browser){if(process.env.REQUIRE_BROWSER)throw Error('No browser found');return}
  const html=fs.readFileSync(page)
  server=http.createServer((q,a)=>{
    if(q.url==='/')return a.end(html)
    if(q.url==='/health')return a.end(model.mode==='gone'?'[]':'["GLiNER"]')
    let b='';q.on('data',d=>b+=d);q.on('end',async()=>{
      model.calls++;if(model.mode==='second'&&model.calls>1){a.statusCode=500;return a.end()}
      if(model.mode==='slow')await wait(1500)
      const hits=JSON.parse(b).map(l=>[...l.matchAll(model.names)].map(m=>({type:'PERSON',engine:'GLiNER',score:.95,detector:'ner',start:m.index,end:m.index+m[0].length})))
      a.setHeader('Content-Type','application/json');a.end(JSON.stringify({engines:['GLiNER'],hits,failed:{}}))
    })
  });await new Promise(r=>server.listen(0,'127.0.0.1',r));origin='http://127.0.0.1:'+server.address().port
  profile=fs.mkdtempSync(path.join(os.tmpdir(),'lm-browser-'))
  proc=spawn(browser,['--headless=new','--remote-debugging-port=0','--user-data-dir='+profile,'--no-first-run','--no-sandbox','--window-size=1366,900','about:blank'],{stdio:'ignore'})
  let port;for(let i=0;i<200&&!port;i++){await wait(100);try{port=fs.readFileSync(path.join(profile,'DevToolsActivePort'),'utf8').split('\n')[0]}catch{}}
  let tab;for(let i=0;i<50&&!tab;i++){try{tab=(await(await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t=>t.type==='page')}catch{}if(!tab)await wait(100)}
  ws=new WebSocket(tab.webSocketDebuggerUrl);await new Promise(r=>ws.onopen=r)
  ws.onmessage=e=>{const m=JSON.parse(e.data);if(pending.has(m.id)){pending.get(m.id)(m.result||m);pending.delete(m.id)}else if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.exception?.description||m.params.exceptionDetails.text)}
  await cmd('Runtime.enable');await cmd('Page.enable')
})
test.after(async()=>{
  if(!proc)return
  await Promise.race([cmd('Browser.close'),wait(1500)]);proc.kill();server.close();ws.close()
  for(let i=0;i<20;i++)try{fs.rmSync(profile,{recursive:true,force:true});break}catch{await wait(200)}
})
async function load(mode='ok',url=origin){
  Object.assign(model,{mode,calls:0});await cmd('Page.navigate',{url});await wait(300)
  await until(`typeof Language==='object'&&document.readyState==='complete'&&!startup`);await ev(`Language.set('en')`);await wait(150)
}
const type=t=>ev(`(()=>{docs=${JSON.stringify([].concat(t))};names=docs.map(()=>'');active=0;reset();change()})()`)
const analyze=async t=>{await type(t);await ev(`document.querySelector('#run').click()`);await until(`!document.querySelector('#review').hidden&&document.querySelector('#busy').hidden||document.querySelector('#message').classList.contains('failed')`)}
const commit=async()=>{await ev(`document.querySelector('#commit').click()`);await until(`!!batch&&document.querySelector('#busy').hidden`)}
const deselect=v=>ev(`pick(rv.rows.filter(x=>[...x.values].includes(${JSON.stringify(v)})),false)`)
const view=async()=>JSON.parse(await ev(`JSON.stringify({level:document.querySelector('#checks').dataset.level,title:document.querySelector('#outcome').textContent,about:document.querySelector('#outDesc').textContent,badge:document.querySelector('#mlBadge').textContent,copy:!document.querySelector('#copy').disabled,save:!document.querySelector('#save').disabled,text:current()?.text,state:current()?.status.state,cover:batch?.coverage})`))
const log='user=kvolkov src=10.4.4.4\nZag mqorv aan de balie. Notitie van Qorvath Lumix over ticket.'

test('a model that disappears after the analysis cannot change the result',{skip},async()=>{
  await load('second');await analyze(log);await deselect('kvolkov');await commit();const r=await view()
  assert.equal(r.text,'user=kvolkov src=[IP_001]\nZag [PERSON_001] aan de balie. Notitie van [ORG_001] over ticket.');assert.equal(model.calls,1,'no new request after the review')
})
test('changing the choices again starts from the same analysis',{skip},async()=>{
  const before=(await view()).text;await ev(`document.querySelector('#refine').click()`);await commit();assert.equal((await view()).text,before)
  await ev(`document.querySelector('#refine').click();pick(rv.rows,true)`);await commit();assert.ok((await view()).text.startsWith('user=[USER_001]'))
})
test('nothing can be exported before approval, and a change withdraws it',{skip},async()=>{
  let r=await view();assert.deepEqual([r.copy,r.save],[false,false]);assert.notEqual(r.level,'approved')
  await ev(`document.querySelector('#agree').click()`);r=await view();assert.deepEqual([r.copy,r.save,r.level],[true,true,'approved'])
  await ev(`document.querySelector('#refine').click()`);await commit();r=await view();assert.equal(r.copy,false)
})
test('screen, clipboard and download hold the same text',{skip},async()=>{
  await ev(`document.querySelector('#agree').click()`)
  const got=JSON.parse(await ev(`(async()=>{let copied,saved,name;const clip=navigator.clipboard;Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{copied=t}}});const keep=URL.createObjectURL;URL.createObjectURL=b=>{saved=b;return keep(b)};const click=HTMLAnchorElement.prototype.click;HTMLAnchorElement.prototype.click=function(){name=this.download};await document.querySelector('#copy').onclick();document.querySelector('#save').onclick();URL.createObjectURL=keep;HTMLAnchorElement.prototype.click=click;Object.defineProperty(navigator,'clipboard',{configurable:true,value:clip});return JSON.stringify({copied,saved:await saved.text(),name,screen:document.querySelector('#result').textContent})})()`))
  const {text}=await view();assert.equal(got.copied,text);assert.equal(got.saved,text);assert.equal(got.screen,text);assert.equal(got.name,'masked-1.txt')
})
test('a missing model is shown and is never green or ready',{skip},async()=>{
  await load('gone');await analyze(log);await commit();const r=await view()
  assert.equal(r.state,'model-unavailable');assert.equal(r.level,'amber');assert.equal(r.badge,'Model unavailable');assert.match(r.about,/did not run/);assert.equal(r.cover.model.read,0)
})
test('stopping the model early gives partial coverage with numbers',{skip},async()=>{
  const words='alfa bravo delta echo golf hotel kilo lima mike oscar papa romeo sierra tango victor whisky'.split(' ')
  await load('slow');await type(Array.from({length:200},(_,i)=>words[i%16]+' '+words[i>>4]+' tekst').join('\n'));await ev(`document.querySelector('#run').click()`)
  await until(`!document.querySelector('#enough').hidden`);await wait(2000);await ev(`document.querySelector('#enough').click()`);await until(`!document.querySelector('#review').hidden`);await commit()
  const r=await view();assert.equal(r.state,'partial');assert.notEqual(r.level,'ready');assert.ok(r.cover.model.read>0&&r.cover.model.read<200);assert.match(r.about,/only part/);assert.equal(r.cover.model.stopped,'user')
})
test('cancelling stops requests, keeps the input and makes no output',{skip},async()=>{
  await load('slow');await type(log);await ev(`document.querySelector('#run').click()`);await until(`!document.querySelector('#enough').hidden`);await ev(`document.querySelector('#cancel').click()`)
  const calls=model.calls;await wait(2200);assert.equal(model.calls,calls);assert.equal(await ev(`docs[0].length>0&&!batch&&document.querySelector('#busy').hidden&&/cancelled/i.test(document.querySelector('#message').textContent)`),true)
})
test('an older run never replaces a newer one',{skip},async()=>{
  await load('slow');await type('host=oldhost1x');await ev(`document.querySelector('#run').click()`);await wait(300);model.mode='ok';await analyze('host=newhost2x');await wait(2200)
  assert.ok(await ev(`rv.rows.some(x=>x.values.has('newhost2x'))&&!rv.rows.some(x=>x.values.has('oldhost1x'))`))
})
test('changed input or settings end the review',{skip},async()=>{
  await load();await analyze(log);await commit();await ev(`document.querySelector('#agree').click();document.querySelector('#USER').checked=false;updatePolicy()`)
  assert.equal(await ev(`batch===null&&rv===null&&session===null&&document.querySelector('#save').disabled`),true)
})
test('each file needs its own approval',{skip},async()=>{
  await load();await analyze(['host=ws1 user=kvolkov','ws1.veld.example down']);await commit()
  assert.equal(await ev(`document.querySelector('#fileCount').textContent`),'0 of 2 files approved');await ev(`document.querySelector('#agree').click();document.querySelector('#nextFile').click()`)
  let r=await view();assert.equal(r.copy,false);assert.equal(r.text,'[HOST_001] down');await ev(`document.querySelector('#agree').click();document.querySelector('#prevFile').click()`)
  assert.equal((await view()).copy,true);assert.equal(await ev(`document.querySelector('#saveAll').disabled`),false)
})
test('masking a reported value keeps the earlier choices',{skip},async()=>{
  await load();await analyze('user=kvolkov src=10.4.4.4\nDossier staat klaar op sycamore.');await deselect('kvolkov');await commit()
  await ev(`[...document.querySelectorAll('#groups button')].find(b=>b.textContent==='Mask value').click()`);await until(`!document.querySelector('#review').hidden&&document.querySelector('#busy').hidden`);await commit()
  assert.equal((await view()).text,'user=kvolkov src=[IP_001]\nDossier staat klaar op [CUSTOM_001].')
})
test('encrypted mapping restores the exact text and refuses a wrong passphrase',{skip},async()=>{
  await load();const text='user=kvolkov {"user":1001} 😀 host=srv-a1';await analyze(text);await commit();await ev(`document.querySelector('#agree').click();window.__f=[];window.download=(d,n)=>window.__f.push([d,n]);document.querySelector('#toolsButton').click();chooseTool(1);document.querySelector('#mapPass').value='correct horse battery'`)
  await ev(`document.querySelector('#export').onclick()`);assert.equal(await ev(`window.__f[0][1]`),'mapping-1.lmmap');assert.equal(await ev(`new TextDecoder('latin1').decode(window.__f[0][0]).includes('kvolkov')`),false)
  const open=async p=>{await ev(`(async()=>{const [d,n]=window.__f[0];document.querySelector('#mapPass').value=${JSON.stringify(p)};const t=new DataTransfer();t.items.add(new File([d],n));const i=document.querySelector('#mapping');i.files=t.files;await i.onchange({target:i})})()`)}
  await ev(`(()=>{const t=current().text;drawer.close();clear();docs=[t];change();chooseTool(1)})()`)
  await open('wrong wrong wrong');assert.match(await ev(`mapError.textContent`),/Could not open/);await open('correct horse battery');assert.equal(await ev(`document.querySelector('#result').textContent`),text)
})
test('clearing leaves no text, and nothing is stored',{skip},async()=>{
  await load();await analyze(log);await commit();await ev('clear()')
  assert.equal(await ev(`JSON.stringify([docs,seed,batch,rv,session,localStorage.length+sessionStorage.length,document.body.innerText.includes('kvolkov')])`),'[[""],null,null,null,null,0,false]')
})
test('the single file works without a server and says so',{skip},async()=>{
  await load('ok',pathToFileURL(new URL(page).pathname.replace(/^\/(\w:)/,'$1')).href);await analyze(log);await commit();const r=await view()
  assert.equal(r.badge,'Browser version');assert.equal(r.cover.model.requested,false);assert.match(r.about,/without the local model/)
})
test('every control has a name, text is legible, and Dutch is complete',{skip},async()=>{
  const names=`[...document.querySelectorAll('button,input:not([type=file]),select,textarea')].filter(e=>e.getClientRects().length&&!e.textContent.trim()&&!e.ariaLabel&&!e.labels?.length).map(e=>e.id||e.className)`
  assert.deepEqual(await ev(names),[]);await ev(`Language.set('nl')`);await wait(200)
  const text=await ev(`document.querySelector('#checks').innerText+' '+document.querySelector('#toolbar').innerText`)
  assert.ok(!/\b(the|warnings|model did|lines|review required|files)\b/i.test(text),text)
  await ev(`document.querySelector('#processed').open=true`);assert.match(await ev(`document.querySelector('#coverageTable').innerText`),/Regels met tekst/)
})
test('the page raised no errors',{skip},()=>assert.deepEqual(errors,[]))
