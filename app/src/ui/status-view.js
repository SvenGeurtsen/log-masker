
// Shows the shared run status. Text only: every decision comes from RunStatus.
const approved=new Set();
const stateTitles={ready:'Ready for your review','review-required':'Review required',partial:'Partial coverage','model-unavailable':'Model unavailable','rules-only':'Rules only',cancelled:'Processing cancelled',blocked:'Export blocked'};
const reasonTexts={credential:'A credential may still be readable. Mask it before you export.','model-unavailable':'The local model did not run. Only rules and built-in models checked this text.','model-partial':'The local model read only part of the text.','embedded-partial':'The built-in models could not read every line.','rules-only':'Only field rules checked this text.',warnings:'Look at the marked places before you export.','unknown-source':'This text has lines or fields that Log Masker does not know. A missed name gives no warning there, so read it completely.','nothing-masked':'Nothing was masked. That does not prove the log is free of sensitive data.','browser-only':'Browser version: rules and built-in models, without the local model.'};
const stopTexts={'time-limit':'The time limit was reached.',user:'You continued without the rest.',failed:'The local model stopped answering.'};
function paintBadge(){
  const badge=el('mlBadge'),stats=batch?.coverage,line=el('modelLine');
  const missing=localService&&!modelNames.length,partial=stats?.model.requested&&stats.model.available&&stats.model.read<stats.lines;
  badge.className=!engineReady?'off':missing||partial?'limited':localService?'on':'browser';
  badge.textContent=!engineReady?'Rules only':missing?'Model unavailable':partial?'Partial coverage':localService?'Local model ready':'Browser version';
  if(line)line.textContent=!engineReady?'The built-in models do not work in this browser. Only field rules are available.':missing?'The local model is not running. Rules and built-in models still work.':localService?'Rules · Built-in models · GLiNER':'Rules · Built-in models. Start the full version for the local model GLiNER.';
}
const exportable=()=>{const r=current();return !!(r&&r.status.exportable&&approved.has(active))};
function approval(){
  const r=current(),blocked=!r?.status.exportable;
  el('agreeBox').hidden=!r||blocked;el('agree').checked=approved.has(active);
  for(const id of ['copy','save','export','explain'])if(el(id))el(id).disabled=!exportable();
  if(r)paintState(r);
  const many=docs.length>1&&!!batch;
  el('fileNav').hidden=!many;
  if(many){el('fileCount').textContent=approved.size+' of '+docs.length+' files approved';el('prevFile').disabled=!active;el('nextFile').disabled=active>=docs.length-1;el('saveAll').disabled=!docs.every((_,i)=>approved.has(i)||!docs[i].trim())}
}
el('agree').onchange=()=>{el('agree').checked?approved.add(active):approved.delete(active);approval();list()};
function paintState(r){
  const s=r.status,ok=exportable(),checks=el('checks');
  checks.dataset.level=ok?'approved':s.level;
  el('seal').textContent=ok?'✓':s.level==='red'?'!':s.level==='amber'?'!':'?';
  el('outcome').textContent=ok?'Approved by you':stateTitles[s.state];
  const texts=s.reasons.filter(k=>reasonTexts[k]).map(k=>reasonTexts[k]);
  if(batch.coverage.model.stopped&&s.reasons.includes('model-partial'))texts.push(stopTexts[batch.coverage.model.stopped]);
  texts.push('No check can prove that a text is anonymous. Read it before you share it.');
  el('outDesc').textContent=texts.join(' ');
}
function paintCoverage(){
  const c=batch.coverage,n=x=>x.toLocaleString(),box=el('coverageTable');
  const part=(x,run)=>!run?'Not used':n(x.read)+' of '+n(c.lines)+' lines ('+x.percent+'%)';
  const w=batch.status.warnings,rows=[['Files',n(c.documents)],['Lines with text',n(c.lines)],['Distinct text patterns',n(c.templates)],
    ['Read by built-in models',part(c.embedded,c.embedded.requested)],['Read by GLiNER',!c.model.requested?'Not used':!c.model.available?'Unavailable':part(c.model,true)],
    ['Skipped lines',n(c.embedded.skipped+c.model.skipped)],['Failed lines',n(c.embedded.failed+c.model.failed)],['Duration',(c.durationMs/1000).toFixed(1)+' s'],
    ['Open warnings',n(w.critical+w.high+w.medium)],['Left visible on purpose',n(w.info)]];
  box.replaceChildren(...rows.map(([k,v])=>{const d=node('div');d.append(node('dt','',k),node('dd','',v));return d}));
}
