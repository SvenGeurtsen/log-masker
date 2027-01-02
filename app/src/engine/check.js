
// Final check of one finished text. Combines three views:
// 1. OutputVerifier, which knows nothing about the analysis.
// 2. Consistency: a value masked in one place must not stay readable in another.
// 3. Readable vendor fields, read back from the output.
// Values that were left visible on purpose are listed as information, not as leaks.
const OutputCheck=(()=>{
 const severityOrder=['critical','high','medium','info'];
 const legacy={critical:'Blocked',high:'Review',medium:'Review',info:'Excluded'};
 const kinds={USER:'Readable account',HOST:'Readable device',DOMAIN:'Readable domain',PERSON:'Readable name',ORG:'Readable organization',EMAIL:'Email address',IP:'IP address',IPV6:'IP address',MAC:'MAC address',SID:'Windows SID',GUID:'GUID',SECRET:'Readable credential',FIREWALL:'Readable device',SERIAL:'Serial number'};
 // PRIVATE, PUBLIC or SPECIAL for an address with or without a port, a mask or a zone.
 const addressScope=v=>/[\d:]/.test(v)&&v.length<64&&LogMasker.parseIP(v.replace(/\[\.\]|\(\.\)|\[dot\]/gi,'.').replace(/^\[|\](?::\d+)?$|\/\d{1,3}$|%[\w.-]+$/g,'').replace(/^([\d.]+):\d{1,5}$/,'$1'))?.scope||'';
 // context: {visible, keep, dictionary, secrets, catalog, off}. dictionary maps masked
 // values in lower case to their type.
 function run(finished,context={}){
  const text=LogFormats.flat(finished),folded=LogFormats.fold(text);
  const {visible=[],keep=null,dictionary=new Map(),secrets=new Set(),catalog=null,off=()=>false}=context;
  const lines=[0];for(let i=text.indexOf('\n');i>=0;i=text.indexOf('\n',i+1))lines.push(i+1);
  const groups=new Map(),taken=[];
  const placeIn=(list,a)=>place(list,a);
  const place=(list,a,b)=>{let l=0,h=list.length;while(l<h){const m=(l+h)>>1;if(list[m][1]<=a)l=m+1;else h=m}return l};
  const hits=(list,a,b)=>{const i=place(list,a,b);return i<list.length&&list[i][0]<b};
  // Addresses that stay readable on purpose. A part of one is no device either.
  const shown=[];LogMasker.addresses(text,(a,b,scope,v)=>{if(off(scope)||keep?.(v))shown.push([a,b,off(scope)])});
  const within=(a,b)=>{const i=place(shown,a,b);return i<shown.length&&shown[i][0]<=a&&b<=shown[i][1]?shown[i]:null};
  const chosen=visible.map(v=>[v.start,v.end]),heads=Fields.headsWithin(folded);
  function flag(severity,type,start,end,scope=''){
   // Trim quotes and brackets first. A label with a trailing quote is still a label.
   while(start<end&&/["'(<{\s]/.test(text[start]))start++;
   while(end>start&&/["')>},;\s]/.test(text[end-1]))end--;
   const raw=text.slice(start,end);
   if(!/[\p{L}\d]/u.test(raw)||/^[\d.]+$/.test(raw)&&IdentityRules.inRange(text,start,end))return;
   if(!raw||/^\[?(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\]?(?::\d+)?$/.test(raw)||IdentityRules.benign(raw))return;
   // Nothing but labels and punctuation is left.
   if(raw.includes('[')&&!/[\p{L}\d]/u.test(raw.replace(/\[(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\]?|\b(?:Bearer|Basic)\b/gi,'')))return;
   if(/USER|PERSON|account|name/i.test(scope+type)&&IdentityRules.genericUser(raw))return;
   if(/^NT (?:AUTHORITY|SERVICE)\\/i.test(text.slice(start,start+13)))return;
   // The name of a column is no value.
   if(severity!=='critical'&&hits(heads,start,end))return;
   if(severity!=='critical'){
    if(hits(chosen,start,end)){severity='info';type='Left visible by reviewer'}
    else if(keep?.(raw)){severity='info';type='On the keep-visible list'}
    else if(scope&&off(scope)||off(addressScope(raw))){severity='info';type='Category switched off'}
    else if(within(start,end)){severity='info';type=within(start,end)[2]?'Category switched off':'On the keep-visible list'}
   }
   if(hits(taken,start,end))return;
   taken.splice(place(taken,start,end),0,[start,end]);
   const key=severity+'/'+type,g=groups.get(key)||{severity,status:legacy[severity],type,count:0,items:[]};
   groups.set(key,g);g.count++;
   if(g.items.length>=100)return;
   let a=0,b=lines.length;while(a+1<b){const m=(a+b)>>1;if(lines[m]<=start)a=m;else b=m}
   g.items.push({line:a+1,start,end});
  }
  for(const v of visible)flag('info','Left visible by reviewer',v.start,v.end);
  // Known credentials that survived anywhere.
  for(const s of secrets)if(s.length>=6)for(let a=text.indexOf(s);a>=0;a=text.indexOf(s,a+s.length))
   if(!/[\p{L}\d]/u.test(text[a-1]||'')&&!/[\p{L}\d]/u.test(text[a+s.length]||''))flag('critical','Known credential',a,a+s.length);
  const seen=[],verify=(part,place,depth)=>{
   // Messages in another notation are read as the original text. What surrounds them is
   // read here, so a sentence in a cell is not judged twice.
   const inner=depth<5&&LogFormats.unpack(part),own=inner?inner.ranges:[];
   for(const f of OutputVerifier.scan(LogFormats.fold(LogFormats.flat(part)))){
    if(f.level!=='critical'&&hits(own,f.start,f.end)&&own[placeIn(own,f.start)][0]<=f.start)continue;
    const p=place(f.start,f.end);if(p)seen.push({...f,start:p[0],end:p[1]});
   }
   if(inner)verify(inner.text,(a,b)=>{const p=inner.place(a,b);return p&&place(p[0],p[1])},depth+1);
  };
  verify(finished,(a,b)=>[a,b],0);
  // One place gets one warning, so the most severe view of it goes first.
  seen.sort((a,b)=>severityOrder.indexOf(a.level)-severityOrder.indexOf(b.level)||a.start-b.start);
  for(const f of seen)flag(f.level,f.type,f.start,f.end,f.type);
  // Masked elsewhere, readable here. Ordinary words that a model once masked are no evidence.
  if(dictionary.size)for(const m of text.matchAll(/[\p{L}\d_$-]+(?:\.[\p{L}\d_$-]+)*/gu)){
   const v=m[0].toLowerCase(),known=dictionary.get(v),t=known?.type;
   // A model result is only repeated when the spelling is the same.
   if(!t||known.exact&&known.exact!==m[0]||v.length<4||text[m.index-1]==='['||/^\s?[=:](?!\d)|^"\s?:/.test(text.slice(m.index+m[0].length,m.index+m[0].length+3)))continue;
   if(!/[\d_.-]/.test(v)&&Lexicon.known(v)&&!Lexicon.name(v))continue;
   flag('high','Masked elsewhere',m.index,m.index+m[0].length,t);
  }
  // A company or a domain that was masked elsewhere, inside a longer name.
  if(dictionary.size||catalog){
   const names=new Map(),unsure=new Map();for(const [v,k] of dictionary)if(!k.exact){const r=KnownNames.root(k.type,v);if(r)names.set(r,k.type);else if(k.type!=='ORG'){const u=KnownNames.root(k.type,v,true);if(u)unsure.set(u,k.type)}}
   for(const alias of catalog?.entries.keys()||[])if(!/\s/.test(alias))names.set(alias,'CLIENT');
   const inLabel=(a,b)=>/\[[A-Z0-9]*_?\d*$/.test(text.slice(Math.max(0,a-12),a))&&/^[A-Z0-9_]*\]/.test(text.slice(b,b+12));
   KnownNames.each(text,names,(a,b,t,whole)=>{if(!inLabel(a,b)&&!(whole&&t!=='CLIENT'&&/^\p{Ll}+$/u.test(text.slice(a,b))&&Lexicon.known(text.slice(a,b))))flag('high','Masked elsewhere',a,b,t)});
   // With a capital in it, such as DELTA-Policy, the word is probably the name.
   KnownNames.each(text,unsure,(a,b,t,whole)=>{if(!whole&&!inLabel(a,b)&&/\p{Lu}/u.test(text.slice(a,b)))flag('medium','Known name inside a longer word',a,b,t)});
   KnownNames.glued(text,names,(a,b)=>flag('medium','Known name inside a longer word',a,b));
  }
  if(catalog)CustomerNames.each(text,catalog,m=>{if(!/\[[A-Z0-9]+_\d*$/.test(text.slice(Math.max(0,m.start-12),m.start)))flag('high','Known customer',m.start,m.end,'CLIENT')});
  // Fixed formats and named fields, read back from the output.
  const technical=XDR.scan(folded);
  for(const m of text.matchAll(/(?<![\w:])(?=[\da-f]{0,4}:)(?:[\da-f:]|\.(?!\.)){4,45}(?![\w:])/gi)){const a=LogMasker.parseIP(m[0]);if(a&&!technical.inTech(m.index,m.index+m[0].length))flag('high','IP address',m.index,m.index+m[0].length,a.scope)}
  IdentityRules.scan(folded,null,m=>{if(m.type==='SECRET')flag('critical','Readable credential',m.start,m.end,'SECRET');else flag('high',kinds[m.type]||m.type,m.start,m.end,m.scope||m.type)});
  for(const m of text.matchAll(/\b(?:password|secret|authorization|access_token|api[_-]?key|client_secret)["']?[ \t]*[:=][ \t]*("[^"\r\n]*"|'[^'\r\n]*'|(?:bearer|basic)[ \t]+[^\s,;}"']+|[^\s,;}]+)/gi)){
   const v=m[1].replace(/^["']|["'\\]+$/g,'');
   if(/^(?:null|true|false|\d{1,2}|\*+|\$[\w({].*|%\w+%|<[^>]*>)$/i.test(v)||/\[REDACTED\]/.test(v)||v.length<3||Lexicon.known(v))continue;
   flag('critical','Readable credential',m.index+m[0].length-m[1].length,m.index+m[0].length,'SECRET');
  }
  // A serial number without a word that tells whose it is. A zone file counts by date.
  Fields.each(folded,f=>{const v=f.value.trim();if(/^(?:serial|sn|s\/n)$/i.test(f.key)&&/^[a-z\d][a-z\d-]{7,39}$/i.test(v)&&/\d{4}/.test(v)&&!/^(?:19|20)\d{6,8}$/.test(v)){const a=f.start+f.value.indexOf(v);flag('medium','Possible serial number',a,a+v.length,'SERIAL')}});
  SourceRules.each(folded,null,m=>flag('high',kinds[m.type]||'Readable identity field',m.start,m.end,m.scope||m.type),()=>{},()=>{});
  for(const h of IC.inspect(folded).hits)if(!Roles.field(h.key)?.technical)flag('medium',kinds[h.type]||h.type,h.start,h.end,h.type);
  // Layouts that a vendor parser could not follow are worth knowing, but are no leak.
  for(const f of SocFields.scan(folded).issues)flag('info',f.label,f.start,Math.min(text.length,f.start+1));
  return [...groups.values()].sort((a,b)=>severityOrder.indexOf(a.severity)-severityOrder.indexOf(b.severity)||b.count-a.count);
 }
 return {run};
})();
