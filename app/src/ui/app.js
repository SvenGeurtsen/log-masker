
'use strict';

const el = id => document.getElementById(id);
const input = el('source');
const output = el('result');
const terms = el('terms');
const say = text => { const m=el('message');m.classList.remove('failed');m.setAttribute('role','status');m.textContent = text; };
// Errors that stop the work. Announced immediately and shown prominently.
const fail = text => { say('');const m=el('message');m.classList.add('failed');m.setAttribute('role','alert');m.textContent = text;m.scrollIntoView({block:'nearest'}); };
let docs=[''], names=[''], active=0, batch=null, seed=null, job=null, revision=0;
const current=()=>batch?.results[active];
const maxBytes=64*1024*1024;
// A text box cannot hold a large log. Show the start and keep the full text in memory.
const editable=2*1024*1024;
function showInput(){
  const text=docs[active],long=text.length>editable;
  input.readOnly=long;input.value=long?text.slice(0,100000):text;
  el('longNote').hidden=!long;
}
const categories = {
  PRIVATE:'Private IPs', PUBLIC:'Public IPs', SPECIAL:'Special-purpose IPs',
  EVENT:'XDR event IDs', INSTANCE:'XDR correlation IDs', SID:'Windows SIDs', GUID:'GUIDs & UUIDs', CUSTOMER:'Customer IDs', USER:'Usernames', HOST:'Hostnames', FIREWALL:'Firewall names', SERIAL:'Firewall serials', DOMAIN:'Domains', EMAIL:'Email addresses',
  MAC:'MAC addresses', ORG:'Organizations', PERSON:'People', IDENTIFIER:'Unclassified IDs', LOCATION:'Locations', DATE:'Birth dates', MONEY:'Amounts', LICENSE:'Licences', BSN:'Citizen service numbers (BSN)', IBAN:'Bank accounts (IBAN)', PHONE:'Phone numbers', ADDRESS:'Addresses & postcodes', CARD:'Payment cards', INCIDENT:'Case numbers', CUSTOM:'Custom terms'
};
const scopeHints = {
  PRIVATE:'RFC 1918 · IPv6 ULA',
  PUBLIC:'Public IPv4 & IPv6',
  SPECIAL:'Loopback, link-local & more'
};
const switches = Object.entries(categories).map(([key, title]) => {
  const box = document.createElement('input');
  box.type = 'checkbox';
  box.id = key;
  box.checked = box.defaultChecked = true;
  const label = document.createElement('label');
  if (scopeHints[key]) {
    const text = document.createElement('span');
    const hint = document.createElement('small');
    hint.textContent = scopeHints[key];
    box.setAttribute('role','switch');
    box.setAttribute('aria-label',title);
    text.append(title, hint);
    label.append(text, box);
    el('ipControls').append(label);
  } else {
    label.append(box, title);
    el('categories').append(label);
  }
  return box;
});
function settings() {
  const result = Object.fromEntries(switches.map(box => [box.id, box.checked]));

  result.customerNames=el('clientNames').value;
  result.keep=el('keep').value;
  result.subnet = el('subnet').checked;
  for (const key of ['prefix4','prefix6']) {
    if (result.subnet && !el(key).validity.valid) throw RangeError('Check both subnet lengths.');
    result[key] = el(key).valueAsNumber;
  }
  return result;
}
function updatePolicy() {
  el('prefixes').hidden = !el('subnet').checked;
  const skipped = switches.filter(box => !box.checked).map(box => categories[box.id]);
  el('policyStatus').textContent = skipped.length ? ' · ' + skipped.length + ' excluded' : ' · All categories';
  el('warning').hidden = !skipped.length;
  el('warning').textContent = 'May remain visible: ' + skipped.join(', ');
  if (el('profile')) showProfile();
  reset();
}
// Fixed starting points for common recipients. Lists the categories left visible.
const profiles = {
  full:{title:'Mask everything',about:'Default. Suitable for public AI assistants and unknown recipients.',visible:''},
  vendor:{title:'Vendor support',about:'Keeps public IPs, serial numbers and event IDs that a vendor needs.',visible:'PUBLIC SPECIAL SERIAL GUID EVENT INSTANCE'},
  team:{title:'Internal handover',about:'Keeps systems visible and hides people and customers.',visible:'PRIVATE PUBLIC SPECIAL HOST FIREWALL SERIAL DOMAIN MAC SID GUID EVENT INSTANCE INCIDENT'}
};
function applyProfile(id) {
  const visible=new Set(profiles[id].visible.split(' '));
  for (const box of switches) box.checked=!visible.has(box.id);
  updatePolicy();
}
function showProfile() {
  const off=switches.filter(b=>!b.checked).map(b=>b.id).sort().join(' ');
  const id=Object.keys(profiles).find(k=>profiles[k].visible.split(' ').sort().join(' ')===off);
  el('profile').value=id||'custom';
  el('profileAbout').textContent=id?profiles[id].about:'Own selection of categories.';
}
el('ipControls').onchange = updatePolicy;
el('settings').onchange = updatePolicy;
el('prefix4').oninput = el('prefix6').oninput = reset;
el('defaults').onclick = () => {
  
  el('subnet').checked = false;
  el('prefix4').value = '24';
  el('prefix6').value = '64';
  for (const box of switches) box.checked = true;
  updatePolicy();
};

function download(text, filename) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([text], {type:'text/plain;charset=utf-8'}));
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}
let ml=false,rejections=[],startup=null;
let advanced=[],partialScan=false;
const localService=location.protocol==='http:'&&location.hostname==='127.0.0.1';
function setML(on){
 ml=on;
 const badge=el('mlBadge');
 const complete=on&&advanced.length===1&&!partialScan;
 badge.className=complete?'on':on?'limited':'off';
 badge.textContent=complete?'ML Connected':on?'ML Limited':'ML Disconnected';
 badge.title=on?['Embedded models',...advanced].join(' · ')+(partialScan?' · Partial advanced scan':''):'Rules only';
 el('modelLine').textContent=on?'Embedded ✓   ·   GLiNER '+(advanced.includes('GLiNER')?'✓':'unavailable')+(partialScan?'   ·   Advanced coverage incomplete. Check remaining values.':''):'Only field rules available. Check the output carefully.';
}
function workerSource(){
 return [...document.querySelectorAll('script[data-engine]')].map(s=>s.textContent).join('\n')+'\n'+probe.toString()+'\n';
}
function testLocalML(){
 let url;
 try{
  url=URL.createObjectURL(new Blob([workerSource()+'try{probe();postMessage(true)}catch{postMessage(false)}'],{type:'text/javascript'}));
  const w=new Worker(url);startup=w;
  const finish=ok=>{if(startup===w){startup=null;setML(ok)}w.terminate();URL.revokeObjectURL(url)};
  w.onmessage=e=>finish(e.data===true);w.onerror=()=>finish(false);
 }catch{if(url)URL.revokeObjectURL(url);setML(false)}
}
function probe() {
  if(!V10.detect('Jan de Vries werkt bij Noordlicht BV in Utrecht.').some(c=>c.type==='PERSON'&&Number.isFinite(c.score)))throw Error('v10 probe failed');
  const hits=ContextNER.detect('Login by alex from ws-soc-01 for Example Labs');
  if(!hits.some(x=>x.type==='USER'&&Number.isFinite(x.score))) throw Error('Probe failed');
}
function workerMain() {
  let planned=null;
  self.onmessage=({data:{docs,terms,options,seed,hits,plan}})=>{
    if(plan){
      try{planned=CaseTools.plan(docs,terms,options);postMessage({lines:planned.map(p=>p.line)})}
      catch{planned=null;postMessage({lines:[]})}
      return;
    }
    if(planned&&hits)options.answers=CaseTools.answered(planned,hits);
    function run() {
      if(options.hybrid){try{probe()}catch{throw Error('Local ML failed')}}
      return CaseTools.process(docs,terms,options,(value,phase)=>postMessage({value,phase}),seed);
    }
    let mlFailed=false;
    try {
      try {postMessage({batch:run()});}
      catch(e) {
        mlFailed=e.message==='Local ML failed'||/Hybrid mode|Split log for v10|Local model missing|Hybrid limit/.test(e.message);
        if(!options.hybrid||options.omit||(!mlFailed&&e instanceof RangeError))throw e;
        options.hybrid=false;
        postMessage({batch:run(),fallback:true});
      }
    } catch(e) {postMessage({mlFailed,error:e instanceof RangeError?e.message:'Could not process this input. No output generated.'});}
  };
}
function stop() {
  if(job){job.abort?.abort();job.worker.terminate();URL.revokeObjectURL(job.url);job=null;}
  el('busy').hidden=true;
}
function clearPreview(){
  el('stats').textContent=el('privateText').textContent='';
  el('privateText').hidden=true;
}
function empty(){resetBoard();phase(1);
  output.replaceChildren();
  el('heading').textContent='Masked log';
  el('groups').replaceChildren();el('checks').hidden=true;
  el('counts').replaceChildren();el('total').textContent='';
  el('agree').checked=false;
  for(const key of ['save','copy','explain','export','restore','preview','lock'])if(el(key))el(key).disabled=true;
  clearPreview();
}
function reset(keep=false){if(!keep){el("filters").replaceChildren();el("collapse").onclick=null;rv=null;shown=[];el("sections").replaceChildren();el("query").value="";context();el("apply").onclick=null;}
  revision++;stop();batch=null;empty();
  if(keep!==true)rejections=[];
  el('termsCount').textContent=terms.value?'('+terms.value.split('\n').filter(Boolean).length+')':'';
  el('lines').textContent=docs[active]? (docs[active].match(/\n/g)?.length||0)+1+' lines':'';
  list();say('');
}
function list(){
  el('docs').replaceChildren(...docs.map((_,i)=>new Option((docs[i]===demoLog?'Sample':names[i]||Language.tr('File '+(i+1)))+(batch?' · '+((batch.results[i].findings.length||batch.results[i].vendorReview.length||batch.results[i].learned.length)?'Review':'Checked'):''),String(i))));
  el('docs').value=String(active);
}
function change(){
  list();showInput();
  el('lines').textContent=docs[active]?(docs[active].match(/\n/g)?.length||0)+1+' lines':'';
  empty();if(batch)render();
}
function add(parts,titles=[]) {  const demo=docs.length===1&&docs[0]===demoLog;
  const all=docs.length===1&&(!docs[0]||demo) ? parts : docs.concat(parts);
  if(all.length>64||all.reduce((a,s)=>a+new Blob([s]).size,0)>maxBytes)return fail('Project limit is 64 documents and 64 MiB total.');
  names=(all.length===parts.length?[]:names).concat(parts.map((_,i)=>titles[i]||''));
  docs=all;active=docs.length-parts.length;reset();change();say('Run Analyze to update all files.');
}
input.oninput=()=>{if(input.readOnly)return;docs[active]=input.value;reset();list();};
el('clientNames').oninput=()=>{
  const n=el('clientNames').value.split(/[|\n]/).filter(s=>s.trim()).length;
  el('clientCount').textContent=n?' · '+n+' active':'';
  reset();
};
el('keep').oninput=()=>{
  const n=el('keep').value.split('\n').filter(s=>s.trim()).length;
  el('keepCount').textContent=n?' · '+n+' active':'';reset();
};
el('clientOpen').onclick=()=>el('clientFiles').click();
el('clientClear').onclick=()=>{
  el('clientNames').value='';el('clientNames').oninput();el('clientNote').textContent='List cleared. Mask again to update files.';
};
el('clientFiles').onchange=async e=>{
  const files=[...e.target.files];e.target.value='';if(!files.length)return;
  const note=msg=>el('clientNote').textContent=msg;
  const box=el('clientNames');
  reset();
  const id=revision;
  try{
    if(files.length>32||files.reduce((s,f)=>s+f.size,0)>32768)throw RangeError('Choose up to 32 lists and 32 KiB total.');
    const rows=[box.value];
    for(const f of files){
      if(!/\.txt$/i.test(f.name))throw RangeError('Choose UTF-8 .txt files only.');
      const text=new TextDecoder('utf-8',{fatal:true}).decode(await f.arrayBuffer());
      if(text.includes('\0'))throw Error('Binary input');
      rows.push(text.replace(/\r\n?/g,'\n'));
    }
    if(id!==revision)return;
    const merged=[...new Set(rows.join('\n').split('\n').map(s=>s.trim()).filter(Boolean))].join('\n');
    const catalog=CustomerNames.compile(merged);
    if(!catalog)throw RangeError('List is empty.');
    box.value=merged;box.oninput();
    note(catalog.entries.size+' aliases loaded. Run Analyze to apply.');
  }catch(err){
    if(id===revision)note(err instanceof RangeError?err.message:'Use UTF-8 text. List unchanged.');
  }
};
terms.oninput=()=>{reset();list();};
el('docs').onchange=()=>{active=Number(el('docs').value);change();};
el('blank').onclick=()=>add(['']);
el('remove').onclick=()=>{
  if(docs[active]&&!confirm(Language.tr('Remove this input and recalculate labels on the next run?')))return;
  docs.splice(active,1);names.splice(active,1);if(!docs.length){docs=[''];names=['']}active=Math.min(active,docs.length-1);reset();change();
};
function clear(){
  docs=[''];names=[''];active=0;seed=null;
  for(const id of ['source','keep','clientNames','terms','reply','pass','mapPass','files','vault','mapping'])el(id).value='';
  el('clientNote').textContent='UTF-8 · 200 aliases · 8,192 characters';el('clientCount').textContent=el('keepCount').textContent='';el('vaultStatus').textContent='';
  el('defaults').click();change();
}
el('clear').onclick=clear;
window.addEventListener('pagehide',clear);
const demoLog='08:41:06  VPN    event=login_failed\nsrc=10.1.2.3 user=alex host=lab-west\n08:41:23  VPN    event=login_success\nsrc=0x0A010203 user=alex\nLogin by alex from ws-soc-01 for Example Labs\ncustomer_id=CUST-90812\nSID=S-1-5-21-1846-3219-4502-1101\n08:42:11  PROXY  action=deny\ndst=8.8.8.8 relay=192.0.2.18 token=demo-value';
el('sample').onclick=()=>{
 if(docs.some(Boolean)&&docs[0]!==demoLog){say('Sample kept separate. Clear the project first to load it.');return}
 add([demoLog]);say('Example only. Adding a file replaces this sample.');
};
input.addEventListener('paste',()=>{if(input.value===demoLog)input.select()});
input.addEventListener('beforeinput',e=>{if(input.value===demoLog&&e.inputType==='insertText')input.select()});
el('open').onclick=()=>el('files').click();
el('files').onchange=async e=>{
  const files=[...e.target.files];e.target.value='';if(!files.length)return;
  if(files.length>64||files.reduce((n,f)=>n+f.size,0)>maxBytes)return say('Choose up to 64 UTF-8 files, 64 MiB total.');
  const id=revision;
  try {
    const parts=[];
    for(const f of files){
      const s=new TextDecoder('utf-8',{fatal:true}).decode(await f.arrayBuffer());
      if(s.includes('\0'))throw Error('Binary input');
      parts.push(s);
    }
    if(id===revision)add(parts,files.map(f=>f.name));
  }catch{fail('Choose UTF-8 text files only.');}
};
function manual(s) {
  if(!s.trim()||/[\r\n]/.test(s))return say('Select a value on one line.');
  if(!terms.value.split('\n').includes(s))terms.value+=(terms.value?'\n':'')+s;
  el('CUSTOM').checked=true;el('manual').open=true;updatePolicy();list();
}
el('select').onclick=()=>manual(input.value.slice(input.selectionStart,input.selectionEnd));
// Send distinct lines in small batches. The user can stop waiting and continue
// with the answers so far. A slow computer then still gives a result.
const modelBudget=180000;
async function askModel(lines,worker){
  const hits=[],abort=job.abort=new AbortController(),end=Date.now()+modelBudget;
  let enough=false;
  el('enough').hidden=false;el('enough').onclick=()=>{enough=true;el('enough').hidden=true};
  try{
    while(hits.length<lines.length&&!enough&&Date.now()<end){
      // The server accepts 64 lines and 1 MiB per request. Longer lines stay with the embedded model.
      const part=[];let size=0;
      while(hits.length+part.length<lines.length&&part.length<32){
        const next=lines[hits.length+part.length],line=next.length>65536?'':next;
        if(part.length&&size+line.length>65536)break;
        part.push(line);size+=line.length;
      }
      el('phase').textContent='Local model · '+hits.length+' of '+lines.length+' distinct lines';el('progress').value=100*hits.length/lines.length;
      const r=await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json','X-Log-Masker':'2'},body:JSON.stringify(part),signal:abort.signal,redirect:'error',cache:'no-store'});
      if(!r.ok)throw Error();
      const result=await r.json();
      if(job?.worker!==worker)return null;
      advanced=result.engines;if(!result.engines.length)break;
      hits.push(...result.hits);
    }
  }catch{if(job?.worker!==worker)return null}
  finally{el('enough').hidden=true}
  partialScan=hits.length<lines.length;
  return hits;
}
async function run(keep=false,omit=null){
  reset(keep);list();if(!docs.some(s=>s.trim()))return say('Paste a log or add files first.');
  if(docs.reduce((a,s)=>a+new Blob([s]).size,0)>maxBytes)return say('Project limit is 64 MiB.');
  try {
    const options={...settings(),hybrid:!(omit&&rv?.data.rulesOnly),rejections,omit};
    const code=workerSource()+'('+workerMain.toString()+')();';
    const url=URL.createObjectURL(new Blob([code],{type:'text/javascript'}));
    const worker=new Worker(url);job={url,worker};
    el('busy').hidden=false;el('phase').textContent='Starting local worker';el('progress').value=0;
    say('Processing locally…');
    worker.onmessage=({data})=>{
      if(job?.worker!==worker)return;
      if(data.lines){job.planned?.(data.lines);return;}
      if(data.phase){el('phase').textContent=data.phase;el('progress').value=data.value;return;}
      stop();
      startup=null;if(data.error){if(data.mlFailed)setML(false);return fail(data.error);}
      setML(options.hybrid&&!data.fallback);
      const excluded=switches.filter(b=>!b.checked).map(b=>categories[b.id]);
      el('warning').hidden=ml&&!excluded.length;
      el('warning').textContent=(ml?'':'ML disconnected. Only field rules ran. Review the output and retry Analyze. ')+(excluded.length?'May remain visible: '+excluded.join(', '):'');
      data.batch.rulesOnly=!!data.fallback||!!rv?.data.rulesOnly;
      if(omit){batch=data.batch;batch.omitted=true;list();render()}else startReview(data.batch);
      if(data.fallback){say('ML unavailable or over its size limit. Completed with rules only.');}
    };
    worker.onerror=()=>{if(job?.worker===worker){stop();startup=null;setML(false);fail('Worker failed. No export created.');}};
    advanced=[];partialScan=false;
    const texts=terms.value.split('\n').filter(Boolean);
    let hits=null;
    if(localService&&options.hybrid){
      el('phase').textContent='Preparing text for the local model';
      const lines=await new Promise(done=>{job.planned=done;worker.postMessage({plan:true,docs,terms:texts,options})});
      if(job?.worker!==worker)return;
      hits=await askModel(lines,worker);
      if(job?.worker!==worker)return;
    }
    worker.postMessage({docs,terms:texts,options,seed,hits});
  }catch(e){stop();startup=null;setML(false);fail(e instanceof RangeError?e.message:'Local worker unavailable.');}
}
el('run').onclick=()=>run();
el('cancel').onclick=()=>{reset();say('Cancelled. Input retained.');};
function button(text,action){
  const b=document.createElement('button');b.textContent=text;b.onclick=action;return b;
}
function approval(){
  const r=current();
  const blocked=!r?.verified||r.findings.some(g=>g.status==='Blocked');
  // A clean scan is not proof. Every export needs an explicit confirmation.
  const pending=!!r;
  el('agreeBox').hidden=blocked||!pending;
  for(const id of ['copy','save','export','explain'])if(el(id))el(id).disabled=!!(blocked||(pending&&!el('agree').checked));
}
el('agree').onchange=approval;
function showText(text,origin=0){
  const learned=new Set(current()?.learned.map(m=>m.output));
  const start=Math.max(0,origin-12000), end=Math.min(text.length,start+96000);
  const frag=document.createDocumentFragment();
  if(start)frag.append('… earlier text omitted …\n');
  let offset=start;
  for(const s of text.slice(start,end).split(/(\[(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\])/g)){
    if(s.startsWith('[')&&s.endsWith(']')){
      const m=document.createElement('mark');m.textContent=s;
      tint(m,hue(s==='[REDACTED]'?'SECRET':s.startsWith('[NET')?'IP':s.slice(1).split('_')[0]));
      if(learned.has(offset))m.className='learned';
      frag.append(m);
    }else frag.append(s);
    offset+=s.length;
  }
  if(end<text.length)frag.append('\n… preview limited · download includes all lines …');
  output.replaceChildren(frag);output.scrollTop=0;
}
function render(){
  const r=current();empty();
  const flags=r.findings.reduce((n,g)=>n+g.count,0);
  el('total').textContent=Object.values(r.counts).reduce((a,b)=>a+b,0)+' matches';
  for(const [type,count] of Object.entries(r.counts)){
    const badge=document.createElement('span');badge.textContent=type+' × '+count;el('counts').append(badge);
  }
  el('checks').hidden=false;
  el('status').textContent='Post-check complete · '+flags+(flags===1?' flag · ':' flags · ')+r.learned.length+' ML matches';
  el('status').classList.toggle('attention',!!flags||!!r.vendorReview.length);
  el('note').textContent=(r.findings.some(g=>g.status==='Blocked')?'Possible credential remaining. Export blocked. ':flags?'Inspect flagged values. Up to 100 examples per group. ':'No rule-based warnings. Check the output for missed values. ')+(rejections[active]?.length?'Some ML suggestions were left visible. ':'')+(r.text.length>96000?'Preview is limited to 96,000 characters. ':'');
  if(r.vendorReview.length)el('note').textContent+=' Vendor review — '+r.vendorReview.join(', ')+'.';
  for(const g of r.findings){
    const row=document.createElement('div');row.className='bar';
    const title=document.createElement('strong');title.textContent=g.status+' · '+g.type+' × '+g.count;
    const nav=document.createElement('div');nav.className='actions';let i=0;
    const counter=document.createElement('small');
    const locate=()=>{
      const f=g.items[i];counter.textContent=(i+1)+' / '+g.items.length+' · Line '+f.line;
      const left=Math.max(f.start-90,0);
      output.replaceChildren(r.text.slice(left,f.start));
      const mark=document.createElement('mark');mark.textContent=r.text.slice(f.start,f.end);mark.className='focused';
      output.append(mark,r.text.slice(f.end,f.end+130));output.scrollTop=0;
      el('heading').textContent='Output · line '+f.line;el('resetView').hidden=false;el('repeatHit').hidden=true;el('total').textContent='Finding preview';
    };
    counter.textContent='Line '+g.items[0].line;
    nav.append(counter,button('Locate',locate),button('Next',()=>{i=(i+1)%g.items.length;locate();}),button('Mask value',()=>{
      const f=g.items[i];manual(r.text.slice(f.start,f.end));run();
    }));
    row.append(title,nav);el('groups').append(row);
  }
  if(r.findings.length)el('groups').append(button('Show full preview',()=>{resetView();}));
  if(batch.rulesOnly)el('note').prepend('ML unavailable. Field rules only. ');if(r.learned.length){
    let i=0;const nav=document.createElement('div');nav.className='actions';
    const status=document.createElement('small');
    function select(focus=true){
      const v=r.learned[i];status.textContent=v.engine+' ML '+(i+1)+' / '+r.learned.length+' · '+v.label+(v.engine==='spaCy'?'':' · raw score '+v.score.toFixed(2));
      if(focus){el('resetView').hidden=false;showText(r.text,v.output);const m=[...output.querySelectorAll('mark.learned')].find(x=>x.textContent===v.label);if(m){m.classList.add('focused');m.scrollIntoView({block:'center'})}}
    }
    nav.append(status,button('Locate',()=>select()),button('Next',()=>{i=(i+1)%r.learned.length;select();}));select(false);el('groups').append(nav);
  }
  for(const id of ['preview','restore','lock'])el(id).disabled=false;
  if(batch.omitted)el('note').prepend('You left values visible. Check your choices before sharing. ');approval();phase(3);displayResults(r,flags);window.scrollTo(0,0);say('');
}
el('copy').onclick=async()=>{
  try{await navigator.clipboard.writeText(current().text);say('Masked text copied.');}
  catch{say('Clipboard unavailable. Use Download.');}
};
el('save').onclick=()=>download(current().text,'masked-'+(active+1)+'.txt');
function restored(text){if(drawer.open)drawer.close();
  empty();phase(3);dash.classList.add('privateMode');$('h1').textContent='Private preview';right.scrollIntoView();output.textContent=text;el('heading').textContent='Private · restored';
  say('Original values visible. Run Analyze to hide them.');
}
el('restore').onclick=()=>restored(LogMasker.restore(current().text,CaseTools.mapping(current())));
el('export').onclick=async()=>{
  const password=el('mapPass').value,r=current(),rev=revision,name='mapping-'+(active+1)+'.lmmap';
  if(password.length<12)return mapError.textContent='Enter a passphrase of at least 12 characters.';
  try{
    const data=await seal(LogMasker.pack({text:r.text,mapping:CaseTools.mapping(r)}),password,'lmmap-1');
    if(rev!==revision)return;
    el('mapPass').value='';download(data,name);mapError.textContent='Encrypted mapping saved. Keep the passphrase separate.';
  }catch{mapError.textContent='Could not encrypt the mapping. No file was saved.';}
};
el('import').onclick=()=>el('mapping').click();
el('mapping').onchange=async e=>{
  const file=e.target.files[0];e.target.value='';if(!file)return;
  if(file.size>48*1024*1024)return mapError.textContent='Mapping too large.';
  const id=revision,idx=active;
  try{
    const plain=/\.json$/i.test(file.name);
    if(!plain&&el('mapPass').value.length<12)return mapError.textContent='Enter the passphrase of this mapping first.';
    const data=plain?await file.text():await unseal(file,el('mapPass').value,'lmmap-1');
    if(id===revision&&idx===active)restored(LogMasker.unpack(docs[idx],data));
  }catch{mapError.textContent='Could not open this mapping. Check the passphrase and use the unedited masked file with its own mapping.';}
};
el('reply').oninput=clearPreview;
el('preview').onclick=()=>{
  clearPreview();
  try{
    const {preview,stats}=CaseTools.smart(el('reply').value,batch.results);
    el('stats').textContent=Object.entries(stats).map(([k,v])=>v+' '+k).join(' · ');
    if((stats.exact||stats.normalized)&&confirm(Language.tr('Reveal matching private identities from this project?'))){
      el('privateText').textContent=preview;el('privateText').hidden=false;
    }
  }catch{el('stats').textContent='Could not process this response.';}
};
const {seal,unseal}=Sealing;
// Explicit local export of the label dictionary. No raw documents or passwords are serialized.
async function vault(file){
  const note=s=>el('vaultStatus').textContent=s;
  const password=el('pass').value;
  if(password.length<12)return note('Enter a passphrase of at least 12 characters.');
  if(file&&(docs.some(Boolean)||seed))return note('Clear the current project before loading labels.');
  if(file&&file.size>32*1024*1024)return note('Label dictionary too large.');
  el('pass').value='';
  const rev=revision;
  try{
    if(rev!==revision)return;
    if(file){
      const cleartext=await unseal(file,password,'lmcase-1');
      if(rev!==revision)return;
      const data=JSON.parse(cleartext);
      for(const field of ['labels','networks','counters']){
        if(!Array.isArray(data[field])||!data[field].every(pair=>Array.isArray(pair)&&pair.length===2&&typeof pair[0]==='string'&&
           (field==='labels'?typeof pair[1]==='string'&&/^\[(?!SECRET_)[A-Z0-9]+_(?:IP)?\d{3,}\]$/.test(pair[1]):Number.isSafeInteger(pair[1])&&pair[1]>=0)))throw Error();
      }
      seed=data;reset();note('Project labels loaded. Add files and mask with the original policy.');
    }else{
      const data=await seal(JSON.stringify(batch.seed),password,'lmcase-1');
      if(rev!==revision)return;
      if(data.byteLength>32*1024*1024)return note('Label dictionary too large.');
      download(new Blob([data]),'labels.lmcase');note('Protected labels exported. Keep the passphrase separate.');
    }
  }catch{note('Could not open or save protected labels. Check the passphrase, file and browser support.');}
}
el('lock').onclick=()=>vault(null);
el('unlock').onclick=()=>el('vault').click();
el('vault').onchange=e=>{const f=e.target.files[0];e.target.value='';if(f)vault(f);};
const $=q=>document.querySelector(q);
const header=$('header .bar'),intro=$('.intro'),main=$('main'),grid=$('.grid'),ip=el('ipControls');
$('.brand').innerHTML='<svg width="32" height="36" viewBox="0 0 32 36"><path fill="#59e3c2" d="M16 1L30 6V16Q30 28 16 35Q2 28 2 16V6Z"/><path stroke="#09111a" stroke-width="3" d="M9 12H23M9 18H20M9 24H16"/></svg> Log Masker';
const mode=button('Anonymize',()=>{if(grid.hidden)reset();input.focus();});
mode.className='current';
const restoreTab=button('↶  Restore',()=>{el('private').open=true;el('private').scrollIntoView({block:'center'})});
const tabs=document.createElement('nav');tabs.append(mode,restoreTab);
header.insertBefore(tabs,header.lastElementChild);
header.lastElementChild.append(el('docs'),el('blank'),el('clear'));
el('blank').textContent='+ New';el('clear').textContent='Clear all';
$('.local').remove();
main.append(el('files'),el('sample'),el('open'));intro.lastElementChild.replaceChildren();
intro.lastElementChild.id='steps';
intro.firstElementChild.lastElementChild.textContent='Replace sensitive values with consistent labels. Detected credentials stay redacted.';
ip.querySelector('h2').textContent='☷  Masking settings';
header.insertBefore(el('mlBadge'),header.lastElementChild);
const left=grid.firstElementChild,right=grid.lastElementChild;
left.querySelector('h2').textContent='›_   Log input';
const acts=document.createElement('div');acts.className='actions';left.querySelector('.panelHead').append(acts);acts.append(el('sample'),el('open'));
el('sample').textContent='Load sample';el('open').textContent='Browse';
left.querySelector('.panelHead').append(acts);
const drop=document.createElement('div');drop.id='drop';
input.before(drop);drop.append(input);
const welcome=document.createElement('div');welcome.id='welcome';
welcome.innerHTML='<svg viewBox="0 0 150 100" width="145" aria-hidden="true"><g stroke="#62e6c6" stroke-width="1.5" fill="#152332"><path d="M23 45V33Q23 29 28 29H56L66 38H120V81H23Z"/><g transform="rotate(-9 75 40)"><rect x="49" y="12" width="58" height="66" rx="6"/><path stroke-width="4" d="M59 25H91M59 35H81M59 45H96"/></g><path fill="#153b3e" d="M16 53H134L123 91H27Z"/><path stroke-width="3" d="M75 82V62M66 71L75 62L84 71"/></g></svg><strong>Paste a log or drop a file</strong><small>Use a text-based log, JSON, CSV or TXT file.</small>';
welcome.append(button('Browse files',()=>el('files').click()));drop.append(welcome);
input.placeholder=' ';input.onfocus=()=>drop.classList.add('typing');input.onblur=()=>drop.classList.remove('typing');
drop.ondragover=e=>{e.preventDefault();drop.classList.add('drag')};drop.ondragleave=()=>drop.classList.remove('drag');
drop.ondrop=e=>{e.preventDefault();drop.classList.remove('drag');if(e.dataTransfer.files.length){el('files').files=e.dataTransfer.files;el('files').dispatchEvent(new Event('change'))}};
left.querySelector('.foot').prepend(el('lines'));
el('run').textContent='Analyze →';
const sidebar=document.createElement('aside');
sidebar.innerHTML='<section><h2>☷   Detection guide</h2><ul><li>MAC addresses<b>Rules</b></li><li>Email addresses<b>Rules</b></li><li>Secrets &amp; API keys<b>Redact</b></li><li>Accounts &amp; hosts<b>Hybrid</b></li><li>People &amp; organizations<b>Hybrid</b></li><li>Locations &amp; amounts<b>ML</b></li></ul><p>Review blue ML matches before sharing. A clean check can still miss sensitive details.</p></section>';
sidebar.append(el('kept'),el('clients'),el('settings'),el('manual'));
const privacy=document.createElement('section');privacy.className='privacy';privacy.innerHTML='<h2>Local processing</h2><p>Logs stay on this device. The launcher sends them to local CPU models over loopback. Reloading clears the session. Up to 64 files and 64 MiB per project.</p>';sidebar.append(privacy);
grid.append(sidebar);main.append(el('remove'));$('.options').remove();
left.querySelector('.foot').insertBefore(el('remove'),el('select'));
grid.before($('.info'));grid.after(el('checks'));el('checks').after(right);right.id='out';
const review=document.createElement('div');
review.id='review';review.hidden=true;grid.before(review);
review.innerHTML=`
<section class="rsum">
 <div class="bar"><strong id="headline" role="status"></strong><small id="scope"></small></div>
 <div id="meter"><i></i><i></i><i></i></div>
 <div class="bar"><div id="legend" class="actions"></div><button id="apply">✓ Apply suggestions</button></div>
</section>
<div class="bar tools"><div id="filters" class="actions"></div><div class="actions"><button id="collapse">Collapse all</button><select id="sort" aria-label="Sort findings"><option value="freq">By frequency</option><option value="az">A – Z</option></select></div></div>
<div class="bar search"><input id="query" type="search" placeholder="Filter by value, type or group…" aria-label="Filter findings" autocomplete="off"><button id="all">Select shown</button><button id="none">Clear shown</button></div>
<div id="context" aria-live="polite"></div>
<div id="sections"></div>
<div class="bar dock"><div class="actions"><button id="previous">← Back</button><span id="impact"></span></div><button class="primary" id="commit">Anonymize log →</button></div>`;
const groupsInfo=[
 ['Credentials & secrets','#ff8194','SECRET','M8 11V8a4 4 0 0 1 8 0v3 M5 11h14v10H5z M12 15v2'],
 ['Network & infrastructure','#4ddbf5','IP IPV6 MAC HOST DOMAIN FIREWALL SERIAL','M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4 M6 16v-4h12v4'],
 ['Accounts & identity','#b798ff','USER EMAIL PERSON SID GUID IDENTIFIER EVENT INSTANCE BSN IBAN PHONE ADDRESS CARD','M16 8a4 4 0 1 1-8 0a4 4 0 0 1 8 0 M4 21v-2a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v2'],
 ['Organizations & locations','#ffc16d','ORG CLIENT CUSTOMER LOCATION','M4 21V4h10v17 M14 10h6v11 M2 21h20 M8 8h2 M8 12h2 M8 16h2'],
 ['Other values','#67e8b3','','M3 3h9l10 10-9 9L3 12z M8 8h.1']
];
const typeNames={SECRET:'Credentials',IP:'IPv4',IPV6:'IPv6',CLIENT:'Customer aliases',USER:'Usernames',ORG:'Organizations & company clues',HOST:'Hosts',DOMAIN:'Domains',EMAIL:'Email',PERSON:'People',GUID:'GUIDs',SID:'Windows SIDs',MAC:'MAC',CUSTOM:'Custom terms',BSN:'BSN',IBAN:'IBAN',PHONE:'Phone numbers',ADDRESS:'Addresses',CARD:'Payment cards'};
let rv=null,filter='All',folded=new Set(),shown=[],limits={};
const node=(tag,cls='',str='')=>{const n=document.createElement(tag);n.className=cls;n.textContent=str;return n};
const count=(a,fn)=>a.reduce((n,x)=>n+Number(fn(x)),0);
function startReview(data){
 const index=new Map();
 data.results.forEach((r,i)=>{
  for(const s of r.reviewSpans){
   const secret=s.type==='SECRET',key=secret?'redacted':s.label+'/'+s.type;
   if(!index.has(key)){
    const g=groupsInfo.findIndex(a=>a[2].split(' ').includes(s.type));
    const locked=secret||['IP','IPV6','MAC','EMAIL','CUSTOM','CLIENT'].includes(s.type);
    index.set(key,{key,label:s.label,type:s.type,g:g<0?4:g,locked,selected:true,seen:locked,suggest:!locked&&(!s.ml||s.score>=.75),source:s.field?'Field · '+s.field:s.ml?(s.agreement?'Model agreement · ':'')+s.engine+(s.engine==='spaCy'?'': ' raw '+s.score.toFixed(2))+' · '+s.origin:'Rule',values:new Set(),hits:[]});
   }
   const x=index.get(key);x.hits.push([i,s.start,s.end]);
   if(!secret)x.values.add(docs[i].slice(s.start,s.end));
  }
 });
 const rows=[...index.values()];
 for(const x of rows){x.value=x.type==='SECRET'?'••••••••  Redacted':[...x.values].join(' · ');x.name=typeNames[x.type]||categories[x.type]||x.type;x.search=(x.value+' '+x.name+' '+groupsInfo[x.g][0]).toLowerCase()}
 rv={rows,data};filter='All';folded.clear();limits={};el('query').value='';showReview();
}
function showReview(){
 batch=null;empty();phase(2);list();say('');renderReview();window.scrollTo(0,0);
}
function pick(items,state){
 for(const x of items)if(!x.locked){x.selected=state;x.seen=true}
 renderReview();
}
function context(x){
 const box=el('context');
 if(!x){box.textContent='Hover or focus a value to locate it. Select a chip to toggle masking across the project.';return}
 const [i,a,b]=x.hits[0];
 box.textContent='File '+(i+1)+'  ·  '+x.hits.length+' occurrence'+(x.hits.length===1?'':'s')+'  ·  '+x.source+'  ·  ';
 const r=rv.data.results[i],text=r.text,at=x.type==='SECRET'?text.indexOf('[REDACTED]'):text.indexOf(x.label);
 const label=x.type==='SECRET'?'[REDACTED]':x.label;
 if(at<0)return;
 box.append(node('span','raw',text.slice(Math.max(0,at-52),at)),node('mark','',label),node('span','raw',text.slice(at+label.length,at+label.length+52)));
}
function renderReview(){
 const rows=rv.rows,n=rows.length,locked=count(rows,x=>x.locked),chosen=count(rows,x=>x.selected),left=n-chosen,unseen=count(rows,x=>!x.seen),suggest=rows.filter(x=>x.suggest);
 el('headline').textContent=unseen?unseen+' value'+(unseen===1?'':'s')+' to review':n?'All decisions reviewed':'No values detected';
 el('scope').textContent=docs.length+' file'+(docs.length>1?'s':'')+' · '+(rv.data.rulesOnly?'Field rules only':ml?'Field rules + local ML':'Field rules only');
 [...el('meter').children].forEach((m,i)=>m.style.width=100*[locked,chosen-locked,left][i]/(n||1)+'%');
 el('legend').replaceChildren(...[chosen+' of '+n+' selected',locked+' locked',left+' left visible'].map(t=>node('span','',t)));
 el('apply').textContent='✓ Apply suggestions ('+suggest.length+')';el('apply').disabled=!suggest.length;el('apply').onclick=()=>pick(suggest,true);
 const filters={All:()=>true,Suggested:x=>x.suggest,Selected:x=>x.selected,Unreviewed:x=>!x.seen,Visible:x=>!x.selected};
 el('filters').replaceChildren(...Object.entries(filters).map(([k,fn])=>{const b=button(k+'  '+count(rows,fn),()=>{filter=k;renderReview()});b.setAttribute('aria-pressed',String(k===filter));return b}));
 const q=el('query').value.trim().toLowerCase();
 shown=rows.filter(x=>filters[filter](x)&&x.search.includes(q));
 const out=el('sections');out.replaceChildren();context();
 if(!shown.length)out.append(node('section','empty',n?'No matches in this view. Try All or clear the search.':'Check your log for missed values before sharing.'));
 const editable=shown.some(x=>!x.locked);
 el('all').disabled=el('none').disabled=!editable;
 const visibleGroups=groupsInfo.map((_,g)=>g).filter(g=>shown.some(x=>x.g===g));
 const closed=visibleGroups.every(g=>folded.has(g));
 el('collapse').disabled=!shown.length;el('collapse').textContent=closed?'Expand all':'Collapse all';
 el('collapse').onclick=()=>{for(const g of visibleGroups)closed?folded.delete(g):folded.add(g);renderReview()};
 for(const g of visibleGroups){
  const [name,color,,path]=groupsInfo[g],items=shown.filter(x=>x.g===g);
  const card=node('section','group g'+g),head=node('div','bar'),actions=node('div','actions');
  const title=button('',()=>{folded.has(g)?folded.delete(g):folded.add(g);renderReview()});
  title.className='rtitle';title.setAttribute('aria-expanded',String(!folded.has(g)));
  title.innerHTML='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="'+path+'"/></svg>';
  title.append(node('strong','',name),node('span','',count(items,x=>x.selected)+' / '+items.length),folded.has(g)?'▸':'▾');
  head.append(title,actions);card.append(head);out.append(card);
  if(items.some(x=>!x.locked)){
   const suggested=items.filter(x=>x.suggest);
   if(suggested.length)actions.append(button('Apply '+suggested.length,()=>pick(suggested,true)));
   actions.append(button('Select group',()=>pick(items,true)),button('Clear group',()=>pick(items,false)));
  }else actions.append(node('small','locked','◆ Always masked'));
  if(folded.has(g))continue;
  for(const type of new Set(items.map(x=>x.type))){
   const part=items.filter(x=>x.type===type).sort((a,b)=>(el('sort').value==='freq'&&b.hits.length-a.hits.length)||a.value.localeCompare(b.value));
   const row=node('div','rrow'),h=node('div','actions');
   h.append(node('strong','',part[0].name),node('small','',count(part,x=>x.selected)+' of '+part.length+' selected'));
   if(part[0].locked)h.append(node('small','locked','◆ Locked'));
   else if(part.length>1)h.append(button('All',()=>pick(part,true)),button('None',()=>pick(part,false)));
   const chips=node('div','actions chips');row.append(h,chips);card.append(row);
   for(const x of part.slice(0,limits[type]||100)){
    const b=button('',()=>{if(!x.locked)pick([x],!x.selected)});
    b.setAttribute('aria-pressed',String(x.selected));b.setAttribute('aria-disabled',String(x.locked));
    b.className='chip'+(x.selected?'':' off');b.title=x.source+' · '+(x.locked?'Always masked':x.selected?'Click to leave visible':'Click to mask');
    b.append(node('b','',x.locked?'◆':x.selected?'✓':'○'),node('span','',x.value));
    if(x.source.startsWith('Field ·'))b.append(node('em','','Field'));
    if(x.source.startsWith('Model agreement'))b.append(node('em','','Agreement'));
    if(x.hits.length>1)b.append(node('small','','×'+x.hits.length));
    if(!x.selected)b.append(node('em','','Visible'));
    else if(!x.seen)b.append(node('em','',x.suggest?'Suggested':'Check'));
    b.onmouseenter=b.onfocus=()=>context(x);b.onmouseleave=b.onblur=()=>context();chips.append(b);
   }
   if(part.length>(limits[type]||100))chips.append(button('Show more',()=>{limits[type]=(limits[type]||100)+100;renderReview()}));
  }
 }
 el('impact').textContent=chosen+' selected · '+left+' visible';
 if(left)el('impact').replaceChildren(chosen+' selected · ',node('b','',left+' left visible'));
 el('commit').textContent=docs.length>1?'Anonymize project →':'Anonymize log →';
}
el('all').onclick=()=>pick(shown,true);el('none').onclick=()=>pick(shown,false);
el('query').oninput=el('sort').onchange=renderReview;
el('previous').onclick=()=>{reset();window.scrollTo(0,0)};
el('commit').onclick=()=>{
 const skip=docs.map(()=>[]);
 for(const x of rv.rows)if(!x.selected&&!x.locked)for(const [i,start] of x.hits)skip[i].push(start);
 if(!skip.some(s=>s.length)){batch=rv.data;list();render();return}
 run(true,skip);
};
const editReview=button('← Edit selection',showReview);
el('checks').prepend(editReview);

const checks=el('checks'),dash=node('div'),panes=node('div'),mapPanel=node('section'),toolbar=node('section');
dash.id='dashboard';panes.id='panes';mapPanel.id='mapPanel';toolbar.id='toolbar';
checks.before(dash);dash.append(checks,panes,toolbar);panes.append(mapPanel,right);
const coverage=node('div');coverage.id='coverage';
coverage.innerHTML='<div class="bar"><div id="stateLine"><span id="seal"></span><div><h2 id="outcome"></h2><p id="outDesc"></p></div></div><div id="metrics"></div></div><div id="band"></div>';
const oldHeading=checks.querySelector('h2').parentElement;oldHeading.hidden=true;checks.prepend(coverage);coverage.append(el('counts'));
const findings=node('details');findings.id='findings';findings.innerHTML='<summary>Inspect scan details</summary>';checks.append(findings);findings.append(el('note'),el('groups'));
mapPanel.innerHTML=`<div class="bar mhead"><h2>Pseudonym mapping</h2><button id="reveal">Show originals</button></div>
<div class="maptools"><input type="search" id="lookup" autocomplete="off" spellcheck="false" aria-label="Search mappings"><select id="kind" aria-label="Mapping category"></select></div>
<div id="maplabels"><span>Original</span><span>Pseudonym</span><span>Hits</span></div>
<div id="maprows"></div><div class="bar mfoot"><small id="range"></small><div class="actions"><button id="prevMap" aria-label="Previous mappings">←</button><button id="nextMap" aria-label="Next mappings">→</button></div></div>`;
const outputHead=right.querySelector('.panelHead');
outputHead.querySelector('h2 span').remove();
const viewerActions=node('div','actions');
viewerActions.append(button('Full width',e=>{mapPanel.hidden=!mapPanel.hidden;panes.classList.toggle('wide',mapPanel.hidden);e.currentTarget.textContent=mapPanel.hidden?'Show mapping':'Full width';if(mapPanel.hidden)hideOriginals()}),button('Wrap on',e=>{e.currentTarget.textContent=output.classList.toggle('nowrap')?'Wrap off':'Wrap on'}));
outputHead.append(viewerActions);
const navline=node('div','bar mfoot');navline.append(el('total'));
const navbuttons=node('div','actions');
navbuttons.innerHTML='<button id="resetView">Reset view</button><button id="repeatHit">Next hit ↓</button>';
navline.append(navbuttons);right.append(navline);
const buttons=node('div','bar'),primaryActions=node('div','actions'),otherActions=node('div','actions');
el('save').className='primary';el('save').textContent='↓ Download';el('copy').textContent='Copy output';
editReview.textContent='↶ Refine selection';editReview.id='refine';
const explain=button('Copy with legend',async()=>{
 const text=CaseTools.handover(batch.results,active,Language.get());
 try{await navigator.clipboard.writeText(text);say('Masked text and legend copied.')}catch{download(text,'masked-'+(active+1)+'-legend.txt');say('Clipboard unavailable. Saved as a file.')}
});
explain.id='explain';explain.title='Adds a list of labels without original values, for a colleague or AI assistant';
primaryActions.append(el('save'),el('copy'),explain,editReview);
const another=button('Process another →',()=>{if(confirm(Language.tr('Clear all files, mappings and project settings to start over?'))){clear();window.scrollTo(0,0)}});
another.id='another';otherActions.append(el('restore'),another);
buttons.append(primaryActions,otherActions);
toolbar.append(el('agreeBox'),buttons,el('message'));
right.querySelector('.foot').remove();
const returnMasked=button('← Back to masked log',()=>{if(current())render();else reset()});
returnMasked.id='returnMasked';outputHead.append(returnMasked);
let entries=[],revealed=false,page=0,selectedLabel='',position=-1,originalTotal='',dataText='';
const pageSize=80;
function hue(type){return (groupsInfo.find(g=>g[2].split(' ').includes(type))||groupsInfo.at(-1))[1]}
function tint(elm,color){elm.style.setProperty('--tone',color);return elm}
function hideOriginals(){
 revealed=false;el('lookup').value='';page=0;paintMap();
}
function resetBoard(){
 entries=[];selectedLabel='';position=-1;originalTotal='';dataText='';
 el('kind').replaceChildren();el('band').replaceChildren();el('metrics').replaceChildren();
 hideOriginals();dash.hidden=true;dash.classList.remove('privateMode');mapPanel.hidden=false;panes.classList.remove('wide');viewerActions.firstChild.textContent='Full width';
 findings.open=false;el('message').textContent='';$('.info').append(el('message'));
}
function paintMap(){
 const query=el('lookup').value.trim().toLowerCase(),kind=el('kind').value;
 el('lookup').placeholder=revealed?'Find value or label…':'Find pseudonym…';
 el('reveal').textContent=revealed?'Hide originals':'Show originals';el('reveal').setAttribute('aria-pressed',String(revealed));
 const filtered=entries.filter(x=>(!kind||x.type===kind)&&(!query||x.label.toLowerCase().includes(query)||(revealed&&x.values.some(v=>v.toLowerCase().includes(query)))));
 const rows=el('maprows');rows.replaceChildren();
 const begin=page*pageSize;
 for(const x of filtered.slice(begin,begin+pageSize)){
  const b=tint(button('',()=>locateLabel(x.label)),hue(x.type));
  b.className='maprow';b.setAttribute('aria-pressed',String(x.label===selectedLabel));
  b.title='Locate '+x.label+' in the masked output';
  b.append(node('span',revealed?'sensitive':'concealed',revealed?x.values.join(' · '):'••••••••'),node('code','',x.label),node('span','num','×'+x.n));
  rows.append(b);
 }
 if(!filtered.length)rows.append(node('p','noentries',entries.length?'No matching pseudonyms.':'No reversible mappings. Credentials stay redacted.'));
 el('range').textContent=filtered.length>pageSize?(begin+1)+'–'+Math.min(filtered.length,begin+pageSize)+' of '+filtered.length:filtered.length+' mapping'+(filtered.length===1?'':'s');
 for(const k of ['prevMap','nextMap'])el(k).hidden=filtered.length<=pageSize;
 el('prevMap').disabled=!page;el('nextMap').disabled=begin+pageSize>=filtered.length;
}
function resetView(){
 selectedLabel='';position=-1;el('heading').textContent='Masked output';el('total').textContent=originalTotal;
 el('repeatHit').hidden=el('resetView').hidden=true;
 for(const b of el('maprows').children)b.setAttribute('aria-pressed','false');
 showText(dataText);
}
function locateLabel(label){
 const next=selectedLabel===label?position+label.length:0;
 selectedLabel=label;position=dataText.indexOf(label,next);
 if(position<0)position=dataText.indexOf(label);
 if(position<0)return resetView();
 showText(dataText,position);
 const marks=Array.from(output.querySelectorAll('mark')).filter(m=>m.textContent===label);
 let offset=Math.max(0,position-12000),idx=0;
 for(let a=dataText.indexOf(label,offset);a>=0&&a<position;a=dataText.indexOf(label,a+label.length))idx++;
 const target=marks[idx];marks.forEach(m=>m.classList.add('matched'));
 if(target){target.classList.add('focused');target.scrollIntoView({block:'nearest',inline:'nearest'})}
 el('heading').textContent='Masked output';el('total').textContent=label+' · Line '+dataText.slice(0,position).split('\n').length;
 el('resetView').hidden=false;el('repeatHit').hidden=dataText.indexOf(label)===dataText.lastIndexOf(label);
 for(const b of el('maprows').children)b.setAttribute('aria-pressed',String(b.querySelector('code')?.textContent===label));
}
el('repeatHit').onclick=()=>locateLabel(selectedLabel);
el('resetView').onclick=resetView;
el('lookup').oninput=el('kind').onchange=()=>{page=0;paintMap();el('maprows').scrollTop=0};
el('reveal').onclick=()=>{if(revealed)hideOriginals();else{revealed=true;paintMap()}};
for(const id of ['prevMap','nextMap'])el(id).onclick=()=>{page+=id==='nextMap'?1:-1;paintMap();el('maprows').scrollTop=0};
document.addEventListener('visibilitychange',()=>{if(document.hidden&&revealed)hideOriginals()});
function displayResults(r,flags){
 toolbar.append(el('message'));dataText=r.text;
 const types=new Map(r.reviewSpans.map(s=>[s.label,s.type]));
 entries=r.pairs.map(([label,vs])=>({label,values:[...new Set(vs)],n:vs.length,type:types.get(label)||'CUSTOM'})).sort((a,b)=>a.type.localeCompare(b.type)||b.n-a.n||a.label.localeCompare(b.label));
 el('kind').replaceChildren(new Option('All types',''),...[...new Set(entries.map(x=>x.type))].map(k=>new Option(typeNames[k]||categories[k]||k,k)));
 hideOriginals();
 const blocked=!r.verified||r.findings.some(g=>g.status==='Blocked'),attention=flags||r.vendorReview.length||batch.rulesOnly||batch.omitted||switches.some(b=>!b.checked);
 const total=r.reviewSpans.length;
 checks.dataset.level=blocked?'red':attention||!total?'amber':'green';
 el('seal').textContent=blocked||attention||!total?'!':'✓';
 el('outcome').textContent=blocked?'Export blocked':attention?'Output needs review':total?'No known issues found':'Nothing was masked. Check the log yourself';
 el('outDesc').textContent=(blocked?'Check the flagged values below.':flags?flags+' remaining warning'+(flags===1?'':'s')+'.':r.vendorReview.length?'Inspect vendor-specific warnings.':batch.rulesOnly?'ML unavailable. Only rules were applied.':batch.omitted?'Some project values were left visible.':attention?'Some categories were excluded.':'Two scans found no known patterns. They can miss sensitive values.')+' Review before sharing.';
 for(const [num,label] of [[total,'Masked hits'],[entries.length,'Pseudonyms'],[r.counts.SECRET||0,'Secrets redacted']]){
  const metric=node('div');metric.append(node('strong','',num.toLocaleString()),node('small','',label));el('metrics').append(metric);
 }
 el('counts').replaceChildren();
 for(const [type,n] of Object.entries(r.counts).sort((a,b)=>b[1]-a[1])){
  const color=hue(type),segment=tint(node('i'),color);segment.style.flex=String(n);el('band').append(segment);
  const title=typeNames[type]||categories[type]||type;
  const badge=tint(node('span','',title+'  '+n),color);el('counts').append(badge);
 }
 el('band').hidden=!total;el('counts').hidden=!total;
 findings.open=!!attention||blocked;findings.querySelector('summary').textContent='Scan details · '+flags+' flags · '+r.learned.length+' ML hits';
 originalTotal=dataText.split('\n').length.toLocaleString()+' lines · '+new Blob([dataText]).size.toLocaleString()+' bytes'+(dataText.length>96000?' · Partial preview':'');
 resetView();
}

const drawer=node('dialog');drawer.id='toolsDrawer';drawer.setAttribute('aria-labelledby','toolsTitle');
drawer.innerHTML=`
<div class="bar drawerTop"><h2 id="toolsTitle">Advanced tools</h2><button id="dismiss" aria-label="Close advanced tools">×</button></div>
<div class="toolChoices" role="group" aria-label="Choose a tool"></div>
<div id="toolBody"></div>
<div class="drawerFoot"><i></i>Local session · Reloading clears your data</div>`;
document.body.append(drawer);
const toolData=[
 ['ai','AI response','Restore an AI response','M4 4h16v12H9l-5 4z M8 8h8M8 12h5','Paste a reply that uses labels from this project. Check the matches before revealing private values.'],
 ['private','Mapping','Private mapping','M8 5h12v14H8z M4 8v8M12 9h4M12 13h4','To restore a file, open its masked text as input, enter the passphrase and load the matching mapping. Older plain JSON mappings still open. Credentials stay redacted.'],
 ['resume','Project','Reuse project labels','M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3','Reuse the same labels across files. The protected dictionary excludes logs, custom terms and settings. Load it in an empty project.']
];
const panels=toolData.map(([id,label,title,path,description],i)=>{
 const b=button('',()=>chooseTool(i));b.innerHTML='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="'+path+'"/></svg>';
 b.append(label);b.setAttribute('aria-controls',id);
 drawer.querySelector('.toolChoices').append(b);
 const old=el(id),panel=node('div','toolPanel');
 old.querySelector('summary').remove();old.querySelector('p').remove();
 panel.append(node('h3','',title),node('p','',description),...old.childNodes);
 old.remove();panel.id=id;el('toolBody').append(panel);
 return {panel,b};
});
const toolHint=node('div','toolHint'),mapError=node('div','toolError');mapError.setAttribute('role','status');
el('private').append(node('p','plainWarning','This encrypted file reverses the masking. Keep it and the passphrase apart from shared logs. There is no recovery without the passphrase.'),mapError);
el('toolBody').append(toolHint);
el('reply').placeholder='[USER_001] connected to [HOST_001]';
el('pass').placeholder='At least 12 characters';
el('reply').before(node('label','','AI response'));el('reply').previousElementSibling.htmlFor='reply';
el('pass').before(node('label','','Passphrase'));el('pass').previousElementSibling.htmlFor='pass';
el('mapPass').placeholder='At least 12 characters';el('mapPass').before(node('label','','Passphrase'));el('mapPass').previousElementSibling.htmlFor='mapPass';
el('import').textContent='Load & restore';el('export').textContent='Save encrypted';el('lock').textContent='Save labels';el('unlock').textContent='Load labels';
for(const id of ['preview','import','lock'])el(id).classList.add('primary');
function chooseTool(index){
 panels.forEach(({panel,b},i)=>{panel.hidden=index!==i;b.setAttribute('aria-pressed',String(i===index))});
 clearPreview();el('pass').value=el('mapPass').value='';mapError.textContent='';
 toolHint.textContent=index===0&&el('preview').disabled?'Analyze a log and finish Review to enable this tool.':index===1&&el('export').disabled?'Finish the output review to save a mapping.':index===2&&el('lock').disabled?'Analyze a log to save its labels.':'';
}
const toolsButton=button('',()=>{chooseTool(current()&&!el('preview').disabled?0:1);drawer.showModal();drawer.scrollTop=0;});
toolsButton.id='toolsButton';toolsButton.setAttribute('aria-haspopup','dialog');
toolsButton.innerHTML='<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M3 7h3m5 0h10M3 17h10m5 0h3"/><circle cx="8.5" cy="7" r="2.5"/><circle cx="15.5" cy="17" r="2.5"/></svg>Advanced tools';
const editInput=button('Edit input',()=>{reset();input.focus();window.scrollTo(0,0)});editInput.id='editInput';otherActions.prepend(editInput);
tabs.remove();header.lastElementChild.prepend(toolsButton);
el('dismiss').onclick=()=>drawer.close();
drawer.onclose=()=>{clearPreview();el('pass').value=el('mapPass').value='';el('reply').value='';el('vaultStatus').textContent='';mapError.textContent=''};
drawer.onclick=e=>{if(e.target===drawer&&e.clientX<drawer.getBoundingClientRect().left)drawer.close()};

function phase(n){
 toolsButton.hidden=n===2;
 document.body.classList.toggle('resultMode',n===3);
 dash.hidden=n!==3;

 const reviewing=n===2;
 review.hidden=!reviewing;grid.hidden=n!==1;
 for(const x of [ip,el('profileRow'),$('.info'),el('docs'),el('blank'),tabs])if(x)x.hidden=reviewing;
 $('h1').textContent=reviewing?'Review findings':n===3?'Masked log  ·  File '+(active+1)+' of '+docs.length:'Mask sensitive data';
 intro.querySelector('p').textContent=reviewing?'Choose which values to mask. Suggestions start selected. Locked values stay masked.':n===3?'Check the output for sensitive values before sharing.':'Replace sensitive values with consistent labels. Detected credentials stay redacted.';
 editReview.hidden=!rv;

 right.hidden=n!==3;
 el('steps').innerHTML=['Input','Review','Result'].map((t,i)=>'<span'+(n===i+1?' class="now" aria-current="step"':'')+'><b>'+(i+1)+'</b>'+t+'</span>').join('');
}


const modelLine=document.createElement('p');modelLine.id='modelLine';
modelLine.setAttribute('role','status');el('warning').before(modelLine);
const profileRow=document.createElement('div');profileRow.id='profileRow';
profileRow.innerHTML='<label for="profile">Recipient</label><select id="profile"></select><small id="profileAbout" role="status"></small>';
ip.before(profileRow);
el('profile').append(...Object.entries(profiles).map(([k,p])=>new Option(p.title,k)),new Option('Custom','custom'));
el('profile').lastElementChild.disabled=true;
el('profile').onchange=()=>applyProfile(el('profile').value);
const language=button('',()=>{Language.set(Language.get()==='nl'?'en':'nl');paintLanguage();list()});language.id='language';
function paintLanguage(){language.textContent=Language.get()==='nl'?'EN':'NL';language.setAttribute('aria-label',Language.get()==='nl'?'Switch to English':'Schakel naar Nederlands')}
header.lastElementChild.append(language);
clear();Language.start();paintLanguage();list();testLocalML();
if(localService)fetch('/health',{cache:'no-store'}).then(r=>r.json()).then(list=>{
 if(!job&&!batch){advanced=list;if(ml)setML(true)}
}).catch(()=>{});

