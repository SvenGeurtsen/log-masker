
// The one place that decides what a run is worth. The app and the command line show
// this result and never derive their own.
const RunStatus=(()=>{
 const tally=()=>({read:0,skipped:0,failed:0});
 const coverage=()=>({lines:0,templates:new Set(),embedded:tally(),model:tally()});
  // Add the counts of one part of a large input to the total.
 const merge=(total,part)=>{
  total.lines+=part.lines;for(const t of part.templates)total.templates.add(t);
  for(const k of ['embedded','model'])for(const n in total[k])total[k][n]+=part[k][n];
  return total;
 };
 const percent=(part,all)=>all?Math.floor(1000*part/all)/10:100;
 // run: {embedded, model:{requested, available, stopped}, documents, durationMs, cancelled}
 // stopped: null | 'time-limit' | 'user' | 'failed'
 function summary(cover,run){
  const lines=cover.lines,wanted=!!run.model?.requested,available=wanted&&!!run.model.available;
  const model=available?cover.model:{read:0,skipped:wanted?lines:0,failed:0};
  return {documents:run.documents,lines,templates:cover.templates.size,
   embedded:{requested:run.embedded!==false,...cover.embedded,percent:percent(cover.embedded.read,lines)},
   model:{requested:wanted,available,...model,percent:wanted?percent(model.read,lines):null,stopped:run.model?.stopped||null},
   durationMs:Math.round(run.durationMs||0),cancelled:!!run.cancelled};
 }
 const count=(findings,level)=>findings.reduce((n,f)=>n+(f.severity===level?f.count:0),0);
 // findings: verification groups of one document or of the whole project.
 // unknown: at least one line belongs to no source or field that the engine knows.
 function of(stats,findings=[],masked=0,unknown=false){
  const warnings={critical:count(findings,'critical'),high:count(findings,'high'),medium:count(findings,'medium'),info:count(findings,'info')};
  const reasons=[];
  if(stats.cancelled)reasons.push('cancelled');
  if(warnings.critical)reasons.push('credential');
  if(stats.model.requested&&!stats.model.available)reasons.push('model-unavailable');
  else if(stats.model.requested&&stats.model.read<stats.lines)reasons.push('model-partial');
  if(!stats.embedded.requested||(stats.lines&&!stats.embedded.read))reasons.push('rules-only');
  else if(stats.embedded.read<stats.lines)reasons.push('embedded-partial');
  if(warnings.high||warnings.medium)reasons.push('warnings');
  if(unknown)reasons.push('unknown-source');
  if(!masked)reasons.push('nothing-masked');
  if(!stats.model.requested)reasons.push('browser-only');
  const has=r=>reasons.includes(r);
  const state=has('cancelled')?'cancelled':has('credential')?'blocked':has('model-unavailable')?'model-unavailable':has('rules-only')?'rules-only':has('model-partial')||has('embedded-partial')?'partial':has('warnings')||has('unknown-source')||has('nothing-masked')?'review-required':'ready';
  // Complete only says that everything requested was read. It says nothing about safety.
  const complete=!['cancelled','model-unavailable','rules-only','partial'].includes(state)&&!has('model-partial')&&!has('embedded-partial')&&!has('model-unavailable')&&!has('rules-only');
  return {state,level:state==='blocked'||state==='cancelled'?'red':state==='ready'?'ready':'amber',reasons,complete,exportable:state!=='blocked'&&state!=='cancelled',approval:'required',warnings};
 }
 // 0 is only possible when the caller asked for unattended use, nothing is open and every
 // line belongs to a known source.
 const exitCodes={done:0,error:1,review:2,blocked:3,model:4,incomplete:5};
 function exitCode(status,{unattended=false,modelRequired=false}={}){
  if(status.state==='cancelled')return exitCodes.incomplete;
  if(status.state==='blocked')return exitCodes.blocked;
  if(status.reasons.includes('model-unavailable'))return modelRequired?exitCodes.model:exitCodes.review;
  if(!status.complete)return exitCodes.incomplete;
  return unattended&&!status.warnings.high&&!status.warnings.medium&&!status.reasons.includes('unknown-source')&&!status.reasons.includes('nothing-masked')?exitCodes.done:exitCodes.review;
 }
 return {coverage,merge,summary,of,percent,exitCode,exitCodes};
})();
