
'use strict';
// Each row names one customer. Case-insensitive literal aliases apply to
// this project only. Boundaries prevent ACME from matching ACMErouter.
const CustomerNames=(()=>{
  function compile(value=''){
    const entries=new Map();
    if(value.length>8192)throw RangeError('Keep customer aliases under 8,192 characters.');
    for(const line of value.split(/\r?\n/)){
      const names=line.split('|').map(v=>v.trim()).filter(Boolean);
      for(const name of names){
        if(name.length>160||name.length<2||!/[\p{L}\d]/u.test(name))throw RangeError('Use 2–160 characters and at least one letter or digit per alias.');
        const group=names[0].toLowerCase(),key=name.toLowerCase();
        if(entries.has(key)&&entries.get(key)!==group)throw RangeError('An alias belongs to two customers. Combine or correct the rows.');
        entries.set(key,group);
      }
    }
    if(entries.size>200)throw RangeError('Use up to 200 customer aliases.');
    if(!entries.size)return null;
    const escape=s=>s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
    const words=[...entries.keys()].sort((a,b)=>b.length-a.length).map(escape);
    const re=new RegExp('(?<![\\p{L}\\p{N}_])(?:'+words.join('|')+')(?![\\p{L}\\p{N}_])','giu');
    return {re,entries};
  }
  function each(text,catalog,emit){
    if(!catalog)return;
    for(const hit of text.matchAll(catalog.re)){
      const value=hit[0].toLowerCase();
      emit({type:'CLIENT',start:hit.index,end:hit.index+hit[0].length,client:catalog.entries.get(value)??value});
    }
  }
  return {compile,each};
})();
if(typeof module!=='undefined')module.exports=CustomerNames;

