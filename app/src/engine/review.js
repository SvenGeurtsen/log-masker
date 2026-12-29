
// Turns one analysis into text. An analysis is a snapshot: labelled spans per document.
// Selections only decide which spans of the snapshot are applied, so nothing here can
// detect, forget or relabel a value.
const Review=(()=>{
 // Redacted whatever the reviewer selects.
 const mandatory=new Set(['SECRET','CUSTOM','CLIENT']);
 // Exact formats. The category switches control these, single values do not.
 const locked=type=>mandatory.has(type)||['IP','IPV6','MAC','EMAIL'].includes(type);
 // skip: indexes of spans the reviewer leaves visible.
 function render(source,spans,skip=null){
  const chunks=[],pairs=new Map(),counts={},quoted=[],visible=[],learned=[],kept=[];
  let at=0,length=0,reversible=0;
  const add=s=>{chunks.push(s);length+=s.length};
  spans.forEach((s,id)=>{
   add(source.slice(at,s.start));at=s.end;
   const value=source.slice(s.start,s.end);
   if(skip?.has(id)&&!locked(s.type)){
    visible.push({start:length,end:length+value.length,type:s.type});add(value);return;
   }
   if(s.ml)learned.push({engine:s.engine,start:s.start,end:s.end,output:length,label:s.label,score:s.score});
   // An unquoted JSON number needs a quoted label, with escapes inside a JSON string. Restore removes only these quotes.
   if(s.type!=='SECRET'){
    if(s.quoted)quoted.push(reversible);reversible++;
    const list=pairs.get(s.label);if(list)list.push(value);else pairs.set(s.label,[value]);
   }
   counts[s.type]=(counts[s.type]||0)+1;kept.push(s);
   add(s.quoted+s.label+s.quoted);
  });
  add(source.slice(at));
  const text=chunks.join('');
  LogFormats.validate(source,text);
  return {text,counts,pairs:[...pairs],quoted,visible,learned,reviewSpans:kept};
 }
 return {render,locked,mandatory:type=>mandatory.has(type)};
})();
