
// Dutch interface text. Translates finished text nodes, so the English source stays
// readable. Containers with log data are never touched.
const Language=(()=>{
 const nl=new Map(Object.entries({{nl}}));
 const rules=[
  [/^(\d[\d.,]*) lines$/,'$1 regels'],[/^(\d[\d.,]*) bytes$/,'$1 bytes'],[/^(\d+) matches$/,'$1 treffers'],
  [/^(\d+) values? to review$/,'$1 te beoordelen'],[/^(\d+) files?$/,'$1 bestand(en)'],[/^File (\d+)$/,'Bestand $1'],
  [/^Masked log {2}$/,'Gemaskeerde log  '],[/^File (\d+) of (\d+)$/,'Bestand $1 van $2'],
  [/^(\d+) of (\d+) selected$/,'$1 van $2 geselecteerd'],[/^(\d+) selected$/,'$1 geselecteerd'],[/^(\d+) locked$/,'$1 vergrendeld'],[/^(\d+) (?:left )?visible$/,'$1 zichtbaar'],
  [/^(\d+) left visible$/,'$1 blijft zichtbaar'],[/^(\d+) flags?$/,'$1 waarschuwingen'],[/^(\d+) ML (?:hits|matches)$/,'$1 ML-treffers'],
  [/^(\d+) mappings?$/,'$1 koppelingen'],[/^(\d+) excluded$/,'$1 uitgezonderd'],[/^(\d+) active$/,'$1 actief'],
  [/^✓ Apply suggestions \((\d+)\)$/,'✓ Suggesties toepassen ($1)'],[/^Apply (\d+)$/,'Pas $1 toe'],
  [/^(All|Suggested|Selected|Unreviewed|Visible) {2}(\d+)$/,(_,a,n)=>({All:'Alles',Suggested:'Suggesties',Selected:'Geselecteerd',Unreviewed:'Niet beoordeeld',Visible:'Zichtbaar'})[a]+'  '+n],
  [/^(\d+) remaining warnings?\. /,'$1 resterende waarschuwing(en). '],[/^Scanning file (\d+) \/ (\d+)$/,'Bestand $1 / $2 scannen'],
  [/^Masking file (\d+) \/ (\d+)$/,'Bestand $1 / $2 maskeren'],[/^Verifying file (\d+) \/ (\d+)$/,'Bestand $1 / $2 controleren'],
  [/^(\d+) of (\d+) text patterns$/,'$1 van $2 tekstpatronen'],[/^(\d[\d.,]*) of (\d[\d.,]*) lines \((.+)%\)$/,'$1 van $2 regels ($3%)'],[/^(\d+) of (\d+) files approved$/,'$1 van $2 bestanden goedgekeurd'],[/^(\d+) warnings$/,'$1 waarschuwingen'],[/^(\d+) model hits$/,'$1 modeltreffers'],[/^Checking file (\d+) \/ (\d+)$/,'Bestand $1 / $2 controleren'],[/^Line (\d+)$/,'Regel $1'],[/^(\d+) occurrences?$/,'$1 keer'],[/^(\d+) aliases loaded\. Run Analyze to apply\.$/,'$1 aliassen geladen. Kies Analyseren om ze toe te passen.'],
  [/^(?:Document (\d+): )?Masking would break the (JSON|CSV|XML) on line (\d+)\. .*$/,(_,d,k,n)=>(d?'Document '+d+': ':'')+'Maskeren zou de '+k+' op regel '+n+' breken. Er is geen uitvoer gemaakt. Controleer eigen termen die in de '+k+'-opmaak voorkomen.']
 ];
 const skip='#source,#result,#maprows .maprow span,#maprows code,.chip span,#context mark,#context .raw,#privateText,textarea,script,style,#docs';
 const attributes=['aria-label','title','placeholder'];
 let active='en';
 const original=new WeakMap(),written=new WeakMap();
 function phrase(s){
  const exact=nl.get(s.trim());
  if(exact!==undefined)return s.replace(s.trim(),()=>exact);
  for(const [re,to] of rules)if(re.test(s.trim()))return s.replace(s.trim(),()=>s.trim().replace(re,to));
  const counted=/^(\D+?) {2}(\d[\d.,]*)$/.exec(s.trim());
  if(counted&&nl.has(counted[1]))return nl.get(counted[1])+'  '+counted[2];
  return null;
 }
 function tr(s){
  if(active==='en'||!/[A-Za-z]{2}/.test(s))return s;
  const whole=phrase(s);if(whole!==null)return whole;
  // Status lines join independent phrases with a middle dot or a multiplication sign.
  if(/ [·×] /.test(s))return s.split(/( [·×] )/).map(p=>phrase(p)??p).join('');
  const left=/^(.*?)May remain visible: (.*)$/s.exec(s);
  if(left)return (left[1]&&tr(left[1].trim())+' ')+'Kan zichtbaar blijven: '+left[2].split(', ').map(p=>phrase(p)??p).join(', ');
  // Descriptions join complete sentences.
  return s.split(/(?<=[.!?]) /).map(p=>phrase(p)??p).join(' ');
 }
 function node(n){
  if(!n.data.trim()||n.parentElement?.closest(skip))return;
  if(written.get(n)!==n.data)original.set(n,n.data);
  const v=tr(original.get(n));written.set(n,v);if(n.data!==v)n.data=v;
 }
 function attrs(e){
  const saved=original.get(e)||{},last=written.get(e)||{};
  for(const a of attributes){
   const v=e.getAttribute(a);if(v===null||(a==='title'&&e.matches('.maprow')))continue;
   if(last[a]!==v)saved[a]=v;
   last[a]=tr(saved[a]);if(last[a]!==v)e.setAttribute(a,last[a]);
  }
  original.set(e,saved);written.set(e,last);
 }
 function tree(root){
  if(root.nodeType===3)return node(root);
  if(root.nodeType!==1||root.matches('script,style'))return;
  attrs(root);
  const walk=document.createTreeWalker(root,5);
  while(walk.nextNode()){const n=walk.currentNode;n.nodeType===3?node(n):attrs(n)}
 }
 const watch=new MutationObserver(list=>{for(const m of list){if(m.type==='characterData')node(m.target);else if(m.type==='attributes')attrs(m.target);else m.addedNodes.forEach(tree)}});
 function set(code){
  active=code==='nl'?'nl':'en';document.documentElement.lang=active;tree(document.body);
 }
 function start(){
  watch.observe(document.body,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:attributes});
  set(/^nl\b/i.test(navigator.language)?'nl':'en');
 }
 return {tr,set,start,get:()=>active};
})();
