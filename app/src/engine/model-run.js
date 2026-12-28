
// Sends planned pieces to the local model in small batches. Shared by the app and the
// command line, so both count the same way. Nothing is shortened or left out silently.
const ModelRun=(()=>{
 const batchSize=32,batchChars=65536;
 // ask(lines) resolves to one list of hits per line. Options: until (timestamp),
 // stop() and progress(done, total).
 async function run(planned,ask,{until=Infinity,stop=()=>false,progress=()=>{}}={}){
  const answers=new Map(),unanswered=new Map();let at=0,stopped=null,misses=0;
  while(at<planned.length){
   if(stop()){stopped='user';break}
   if(Date.now()>=until){stopped='time-limit';break}
   const part=[];let size=0;
   while(at+part.length<planned.length&&part.length<batchSize&&(!part.length||size+planned[at+part.length].line.length<=batchChars)){size+=planned[at+part.length].line.length;part.push(planned[at+part.length])}
   progress(at,planned.length);
   try{
    const hits=await ask(part.map(p=>p.line));
    if(!Array.isArray(hits)||hits.length!==part.length)throw Error('Incomplete answer');
    part.forEach((p,i)=>answers.set(p.key,{slots:p.slots,hits:hits[i]}));misses=0;
   }catch{
    // One retry for a passing problem. Two failures in a row mean the model is gone.
    if(!misses++)continue;
    for(const p of part)unanswered.set(p.key,'failed');
    stopped='failed';at+=part.length;break;
   }
   at+=part.length;
  }
  progress(answers.size,planned.length);
  return {answers,unanswered,stopped,pieces:planned.length,read:answers.size};
 }
 return {run};
})();
