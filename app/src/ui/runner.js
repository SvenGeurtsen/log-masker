
// Runs the engine in one worker per review. The worker keeps the analysed input, so a
// changed choice is applied to the same snapshot and never starts a new detection.
const localService=location.protocol==='http:'&&location.hostname==='127.0.0.1';
let session=null,job=null,startup=null,engineReady=false,modelNames=[];
function workerSource(){
  return [...document.querySelectorAll('script[data-engine]')].map(s=>s.textContent).join('\n')+'\n'+probe.toString()+'\n';
}
function probe(){
  if(!V10.detect('Jan de Vries werkt bij Noordlicht BV in Utrecht.').some(c=>c.type==='PERSON'&&Number.isFinite(c.score)))throw Error('Model check failed');
  if(!ContextNER.detect('Login by alex from ws-soc-01 for Example Labs').some(x=>x.type==='USER'&&Number.isFinite(x.score)))throw Error('Model check failed');
}
function workerMain(){
  let input=null,snapshot=null,options=null;
  const progress=(value,phase)=>postMessage({value,phase});
  self.onmessage=({data})=>{
    try{
      if(data.step==='plan'){
        input=data.docs;
        postMessage({id:data.id,planned:CaseTools.plan(input,data.terms,data.options)});
      }else if(data.step==='analyze'){
        input=data.docs||input;options=data.options;
        // Without working models the rules still run, and the status says so.
        if(options.hybrid)try{probe()}catch{options.hybrid=false}
        snapshot=CaseTools.analyze(input,data.terms,options,progress,data.seed);
        postMessage({id:data.id,spans:snapshot.spans,batch:CaseTools.finish(input,snapshot,options,[],progress)});
      }else if(data.step==='finish'){
        postMessage({id:data.id,batch:CaseTools.finish(input,snapshot,options,data.skip,progress)});
      }
    }catch(e){postMessage({id:data.id,error:e instanceof RangeError?e.message:'Could not process this input. No output generated.'})}
  };
}
function openSession(){
  closeSession();
  const url=URL.createObjectURL(new Blob([workerSource()+'('+workerMain.toString()+')();'],{type:'text/javascript'}));
  const worker=new Worker(url),mine=session={url,worker,waiting:new Map(),next:0};
  worker.onmessage=({data})=>{
    if(session!==mine)return;
    if(data.phase){el('phase').textContent=data.phase;el('progress').value=data.value;return}
    const w=mine.waiting.get(data.id);mine.waiting.delete(data.id);if(w)data.error?w.no(RangeError(data.error)):w.ok(data);
  };
  worker.onerror=()=>{if(session===mine){for(const w of mine.waiting.values())w.no(RangeError('Worker failed. No export created.'));closeSession()}};
  return mine;
}
function closeSession(){
  if(!session)return;
  const s=session;session=null;s.worker.terminate();URL.revokeObjectURL(s.url);
}
const request=(s,message)=>new Promise((ok,no)=>{const id=++s.next;s.waiting.set(id,{ok,no});s.worker.postMessage({...message,id})});
function stop(){
  if(job){job.abort.abort();job=null}
  el('busy').hidden=true;el('enough').hidden=true;
}
function busy(phase){
  const mine=job={abort:new AbortController(),revision};
  el('busy').hidden=false;el('phase').textContent=phase;el('progress').value=0;return mine;
}
function testLocalML(){
  let url;
  try{
    url=URL.createObjectURL(new Blob([workerSource()+'try{probe();postMessage(true)}catch{postMessage(false)}'],{type:'text/javascript'}));
    const w=new Worker(url);startup=w;
    const finish=ok=>{if(startup===w){startup=null;engineReady=ok;paintBadge()}w.terminate();URL.revokeObjectURL(url)};
    w.onmessage=e=>finish(e.data===true);w.onerror=()=>finish(false);
  }catch{if(url)URL.revokeObjectURL(url);engineReady=false;paintBadge()}
}
async function modelHealth(){
  try{const r=await fetch('/health',{cache:'no-store'});return r.ok?await r.json():[]}catch{return []}
}
// Read the planned pieces with the local model. The user can continue without the rest.
async function readWithModel(planned,mine){
  const minutes=Number(el('budget').value),started=Date.now();let enough=false;
  el('enough').hidden=false;el('enough').onclick=()=>{enough=true;el('enough').hidden=true};
  try{
    const out=await ModelRun.run(planned,async lines=>{
      const r=await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json','X-Log-Masker':'2'},body:JSON.stringify(lines),signal:mine.abort.signal,redirect:'error',cache:'no-store'});
      if(!r.ok)throw Error();
      const result=await r.json();if(!result.engines.length)throw Error();
      return result.hits;
    },{until:minutes?started+minutes*60000:Infinity,stop:()=>enough||job!==mine,progress:(done,all)=>{
      if(job!==mine)return;el('phase').textContent='Local model · '+done+' of '+all+' text patterns';el('progress').value=all?100*done/all:100;
    }});
    return {...out,durationMs:Date.now()-started};
  }finally{el('enough').hidden=true}
}
// remembered: choices to carry over when a reviewer adds a value to mask.
async function run(remembered=null){
  reset();list();
  if(!docs.some(s=>s.trim()))return say('Paste a log or add files first.');
  if(docs.reduce((a,s)=>a+new Blob([s]).size,0)>maxBytes)return fail('Project limit is 64 MiB.');
  let mine;
  try{
    const options={...settings(),hybrid:true},texts=terms.value.split('\n').filter(Boolean),s=openSession();
    mine=busy('Starting local worker');say('Processing locally…');
    const alive=()=>job===mine&&session===s;
    options.model={requested:localService,available:false,stopped:null,durationMs:0};
    if(localService){
      modelNames=await modelHealth();if(!alive())return;
      if(modelNames.length){
        el('phase').textContent='Preparing text for the local model';
        const {planned}=await request(s,{step:'plan',docs,terms:texts,options});if(!alive())return;
        const read=await readWithModel(planned,mine);if(!alive())return;
        options.answers=read.answers;options.unanswered=read.unanswered;
        options.model={requested:true,available:read.read>0||!planned.length,stopped:read.stopped,durationMs:read.durationMs};
      }
    }
    const done=await request(s,{step:'analyze',docs,terms:texts,options,seed});if(!alive())return;
    stop();el('warning').hidden=true;
    startReview(done.batch,done.spans,remembered);
  }catch(e){
    if(mine&&job!==mine)return;
    stop();closeSession();fail(e instanceof RangeError?e.message:'Local worker unavailable.');
  }
}
// Apply the reviewer's choices to the snapshot of the analysis.
async function applyChoices(skip){
  const s=session,mine=busy('Applying your choices');
  try{
    const done=await request(s,{step:'finish',skip});if(job!==mine||session!==s)return;
    stop();batch=done.batch;approved.clear();list();render();
  }catch(e){if(job===mine){stop();fail(e instanceof RangeError?e.message:'Local worker unavailable.')}}
}
