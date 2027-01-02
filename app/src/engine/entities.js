
// The short name of a company or a domain, and where it stands inside longer names:
// UIA07_EAST4_TARNHOLT, TARNHOLT-VPN-Policy, vpnTarnholt2. The detection masks it there and
// the final check points at what is left, with the same idea of what such a name is.
const KnownNames=(()=>{
 // Parts of a domain name that say nothing about its owner.
 const general=new Set(`corp corporate local localdomain localhost domain domein intern internal intra intranet extern external lan wan adds azuread entra workgroup builtin authority prod production acceptance test testing demo staging example invalid office home main hoofd cloud group groep holding company bedrijf mail smtp webmail mailhost
  www web online digital services service solutions support systems system network netwerk security beheer admin users gebruikers server servers client clients global group shared public private gmail googlemail hotmail outlook live icloud yahoo proton protonmail ziggo kpnmail planet xs4all onmicrosoft microsoft microsoftonline windows google amazonaws azure sharepoint salesforce github gitlab`.trim().split(/\s+/));
 const legal=/^(?:b\.?v\.?|n\.?v\.?|v\.?o\.?f\.?|bvba|vzw|ltd\.?|llc|llp|inc\.?|plc|corp\.?|gmbh|ag|kg|ab|sarl|srl|spa|s\.a\.|stichting|de|het|van|der|den|en|and|the|of|&)$/i;
 // Is this word specific enough to recognize a company by?
 function telling(w,least=4){
  const v=w.toLowerCase();
  if(v.length<least||v.length>40||!/^[\p{L}\d][\p{L}\d-]*$/u.test(v)||/^\d+$/.test(v)||general.has(v))return false;
  return !(Lexicon.certain(v)||Lexicon.small(v)||Terms.strong(v)||Terms.weak(v)||Roles.technical(v)||Roles.thing(v)||Roles.host(v)||Roles.field(v)||Products.known(v)||IdentityRules.genericUser(v));
 }
 // Of a name with hyphens one telling part is enough: tarnholt-tech.
 const specific=(w,least)=>telling(w,least)||w.includes('-')&&!/^(?:srv|ws|pc|dc|lt|vm|fw)\d*-/i.test(w)&&w.split('-').some(p=>/^\p{L}{5,}$/u.test(p)&&telling(p));
 // A name that is a word of computing as well, such as delta. Only good for a warning.
 const doubtful=w=>{const v=w.toLowerCase();return v.length>3&&/^\p{L}+$/u.test(v)&&!general.has(v)&&!Lexicon.certain(v)&&!Roles.field(v)&&!Roles.thing(v)};
 const owner=name=>{
  const p=name.toLowerCase().split('.').filter(Boolean);p.pop();
  if(p.length>1&&/^(?:co|com|org|net|ac|gov|edu)$/.test(p.at(-1)))p.pop();
  return p.at(-1)||'';
 };
 // The short name that a masked value gives, or null. With unsure also a name that could be
 // another word.
 function root(type,value,unsure=false){
  const telling=(w,least)=>specific(w,least)||unsure&&doubtful(w);
  const v=value.trim();
  // tarnholt\jvermond and jvermond@tarnholt.example hold a domain as well.
  if(type==='USER'){const m=/^([^\\/\s@]+)\\+[^\\]|@([\w.-]+\.[a-z]{2,})$/i.exec(v);return m?root('DOMAIN',m[1]||m[2],unsure):null}
  if(type==='CLIENT')return v.length>1&&!/\s/.test(v)?v.toLowerCase():null;
  if(type==='DOMAIN'||type==='EMAIL'||type==='HOST'||type==='FIREWALL'){
   const name=type==='EMAIL'?v.split('@')[1]||'':v;
   if(!name.includes('.'))return type==='DOMAIN'&&telling(name,Lexicon.known(name)?4:3)?name.toLowerCase():null;
   if(!/^[\w.-]+$/.test(name)||/^[\d.]+$/.test(name)||type!=='DOMAIN'&&type!=='EMAIL'&&name.split('.').length<3)return null;
   const w=owner(name);return telling(w)?w:null;
  }
  if(type==='ORG'){
   // The first word that is no legal form. An ordinary word alone says too little.
   const w=v.split(/\s+/).filter(x=>!legal.test(x))[0]||'';
   return telling(w,5)&&!Lexicon.known(w)&&!Lexicon.name(w)&&!Surnames.has(w.toLowerCase())&&!GivenNames.has(w.toLowerCase())?w.toLowerCase():null;
  }
  return null;
 }
 const pieces=/[A-Z]{2,}(?![a-z])|[A-Z]?[a-z]+|[A-Z]+|\p{L}+|\d+/gu,tokens=/[\p{L}\d][\p{L}\d_.-]*[\p{L}\d]/gu;
 // Every place where one of the names stands between separators, or where the capitals or
 // digits change. names: Map of short name to anything. emit(start, end, entry, whole).
 function each(text,names,emit){
  if(!names.size)return;
  const memo=new Map();
  for(const m of text.matchAll(tokens)){
   let hits=memo.get(m[0]);
   if(!hits){
    hits=[];const t=m[0];
    if(t.length<200){
     const parts=[...t.matchAll(pieces)];
     for(let i=0;i<parts.length;i++)for(let j=Math.min(parts.length,i+6)-1;j>=i;j--){
      const a=parts[i].index,b=parts[j].index+parts[j][0].length,v=t.slice(a,b).toLowerCase();
      if(names.has(v)){hits.push([a,b,names.get(v),a===0&&b===t.length]);i=j;break}
     }
    }
    if(memo.size<200000)memo.set(t,hits);
   }
   for(const [a,b,entry,whole] of hits)emit(m.index+a,m.index+b,entry,whole);
  }
 }
 // The same names glued to other letters, as in tarnholtprod. Too uncertain to mask.
 function glued(text,names,emit){
  const list=[...names.keys()].filter(v=>v.length>5&&/^\p{L}+$/u.test(v)&&!Lexicon.known(v)).slice(0,400);if(!list.length)return;
  for(const m of text.matchAll(new RegExp('(?:'+list.sort((a,b)=>b.length-a.length).join('|')+')','gi')))
   if(/\p{L}/u.test(text[m.index-1]||'')||/\p{L}/u.test(text[m.index+m[0].length]||''))emit(m.index,m.index+m[0].length);
 }
 return {root,each,glued};
})();

// One label per real-world entity. Works on the spans of the whole project before
// any text is replaced, so the first file already benefits from later evidence.
const Entities=(()=>{
 const low=s=>s.toLowerCase();
 function link(docs,all,policy){
  const text=(i,s)=>docs[i].slice(s.start,s.end);
  // 1. A named field decides the type of the same value in free text.
  const strong=new Map(),votes=new Map();
  // Identities seen elsewhere in a large file that is processed in parts.
  // Each entry is [type, value, kind, count]. Kinds: sure field, rule, model.
  const evidence=policy.evidence||[];
  for(const [type,value,kind,n] of evidence){
   const v=low(value);
   if(kind==='model'){const m=votes.get(v)||new Map();m.set(type,(m.get(type)||0)+n);votes.set(v,m)}
   else{const old=strong.get(v);if(!old||kind==='sure'&&!old.sure)strong.set(v,{type,sure:kind==='sure'})}
  }
  all.forEach((spans,i)=>spans.forEach(s=>{
   if(s.hex||['SECRET','CUSTOM','CLIENT'].includes(s.type))return;
   const v=low(text(i,s));
   if(s.detector!=='ner'){
    const old=strong.get(v);
    if(!old||(s.sure&&!old.sure))strong.set(v,{type:s.type,sure:!!s.sure});
   }else{const m=votes.get(v)||new Map();m.set(s.type,(m.get(s.type)||0)+1);votes.set(v,m)}
  }));
  all.forEach((spans,i)=>spans.forEach(s=>{
   if(s.hex||['SECRET','CUSTOM','CLIENT'].includes(s.type))return;
   const v=low(text(i,s)),known=strong.get(v);
   if(known&&(s.detector==='ner'||(known.sure&&!s.sure&&['USER','HOST','DOMAIN','PERSON','ORG'].includes(s.type))))s.type=known.type;
   else if(!known&&votes.get(v)?.size>1)s.type=[...votes.get(v)].sort((a,b)=>b[1]-a[1])[0][0];
   // FS01$ is the machine account of host FS01.
   if(['USER','PERSON','HOST'].includes(s.type)&&/^[\w-]{2,15}\$$/.test(v)){s.type='HOST';s.canon=v.slice(0,-1)}
  }));
  // 2. Places and people that the project already knows, then repeated identities.
  Positions.learn(docs,all,policy);
  const names=spread(docs,all,policy,evidence);
  settle(docs,all);
  // The short name of a company has one label, on its own and inside longer names.
  all.forEach((spans,i)=>spans.forEach(s=>{
   if(s.hex||s.client||['SECRET','CUSTOM','CLIENT'].includes(s.type))return;
   const v=low(text(i,s)),own=names.get(v);if(!own)return;
   if(['ORG','DOMAIN'].includes(s.type))s.canon=own.canon||v;
   else if(s.part||['PERSON','LOCATION'].includes(s.type))s.canon=v;
  }));
  // 3. Join notations of one host or account when the match is unambiguous.
  const bare=new Set(),full=new Map(),users=new Set(),mail=new Map();
  const note=(type,v)=>{
   if(type==='HOST'&&!v.includes('.'))bare.add(v);
   if((type==='HOST'||type==='DOMAIN')&&v.includes('.')){const k=v.split('.')[0];(full.get(k)||full.set(k,new Set()).get(k)).add(v)}
   if(type==='USER')users.add(v);
   if(type==='EMAIL'){const k=v.split('@')[0];(mail.get(k)||mail.set(k,new Set()).get(k)).add(v)}
  };
  evidence.forEach(([t,v])=>note(t,low(v)));
  const canon=(i,s)=>s.canon||low(text(i,s));
  all.forEach((spans,i)=>spans.forEach(s=>{
   if(!s.hex)note(s.type,canon(i,s));
  }));
  all.forEach((spans,i)=>spans.forEach(s=>{
   if(s.hex||s.client)return;
   const v=canon(i,s);
   // One device has one label, also when a saved project knows it by its other name.
   if(s.type==='HOST'||s.type==='FIREWALL')s.keys=[s.type+'/'+v,(s.type==='HOST'?'FIREWALL/':'HOST/')+v];
   if(s.type==='HOST'||s.type==='DOMAIN'){
    const k=v.split('.')[0];
    const saved=policy.workspace?.labels;
    if(saved?.has('HOST/'+v)&&!saved.has(s.type+'/'+v)){s.type='HOST';s.keys=['HOST/'+v]}
    else if(bare.has(k)&&full.get(k)?.size===1&&(v===k||v.includes('.'))){s.type='HOST';s.keys=['HOST/'+k,'HOST/'+[...full.get(k)][0]]}
   }else if(s.type==='USER'||s.type==='EMAIL'){
    const k=v.split('@')[0];
    if(users.has(k)&&mail.get(k)?.size===1&&!IdentityRules.genericUser(k)){s.linked=true;s.keys=['USER/'+k,'EMAIL/'+[...mail.get(k)][0]]}
   }
  }));
  return all;
 }
 // One value gets one type in the whole project. A named field counts most, then a rule,
 // then a model. Two named fields only settle the two words for a device.
 const soft=/^(?:Device name|Device in text|Name next to an address|Session|Same place|Same column|Repeated identity)$/;
 function settle(docs,all){
  const seen=new Map(),kinds=new Set(['HOST','FIREWALL','USER','PERSON','ORG','DOMAIN','LOCATION','IDENTIFIER','INCIDENT','LICENSE']);
  const each=f=>all.forEach((spans,i)=>{for(const s of spans)if(!s.hex&&kinds.has(s.type))f(s,low(docs[i].slice(s.start,s.end)))});
  each((s,v)=>{const m=seen.get(v)||seen.set(v,new Map()).get(v),x=m.get(s.type)||{sure:0,rule:0,model:0};x[s.detector==='ner'?'model':s.sure&&!soft.test(s.field||'')?'sure':'rule']++;m.set(s.type,x)});
  const winner=new Map();
  for(const [v,m] of seen)if(m.size>1){
   const order=[...m].sort((a,b)=>(b[1].sure>0)-(a[1].sure>0)||b[1].sure-a[1].sure||(b[1].rule>0)-(a[1].rule>0)||b[1].rule-a[1].rule||b[1].model-a[1].model||(a[0]==='HOST'?-1:1));
   winner.set(v,{type:order[0][0],m});
  }
  if(winner.size)each((s,v)=>{const w=winner.get(v);if(!w||w.type===s.type&&!(w.m.has('HOST')&&w.m.has('DOMAIN')))return;
   const device=t=>t==='HOST'||t==='FIREWALL',site=t=>t==='HOST'||t==='DOMAIN';
   // A web address is a domain, any other full name is the machine.
   if(site(s.type)&&site(w.type)){s.type=/^www\./.test(v)||v.split('.').length<3?'DOMAIN':'HOST';return}
   if(!w.m.get(s.type).sure||device(s.type)&&device(w.type))s.type=w.type;
  });
 }
 function spread(docs,all,policy,evidence=[]){
  const single=new Map(),exact=new Map(),numbers=new Set(),phrases=new Map(),phrase=/^\p{Lu}[\p{L}.'-]*(?: [\p{L}.'-]+)+$/u;
  const learn=(type,v,sure)=>{
   const k=low(v);
   if(!['USER','HOST','FIREWALL','SERIAL','INCIDENT'].includes(type)||type==='INCIDENT'&&!/^[a-z]{3,6}[-_]?\d{5,12}$/.test(k)||!/^[\w.$-]+$/.test(v)||policy[type]===false)return false;
   if(IdentityRules.genericUser(k)||/^\d+$/.test(k)&&k.length<8){if(type==='USER'&&/^\d{5,7}$/.test(k)&&!Numbers.date(k))numbers.add(k);return true}
   if(/[\d_.-]/.test(k)&&/[a-z\d]{3}/.test(k)?k.length>=4:k.length>=5&&!IC.isWord(k))single.set(k,type);
   // An ordinary word in a named field, such as user=paprika. Repeated only in that spelling,
   // and never for the words that every log uses.
   else if(sure&&k.length>=3&&['USER','HOST','FIREWALL'].includes(type)&&!Lexicon.certain(v)&&!Roles.fixed(v))exact.set(v,type);
   return true;
  };
  evidence.forEach(([t,v,kind])=>{if(!learn(t,v,kind==='sure')&&['PERSON','ORG'].includes(t)&&policy[t]!==false&&phrase.test(v)&&v.length>=6)phrases.set(v,t)});
  all.forEach((spans,i)=>spans.forEach(s=>{
   if(s.hex||policy[s.type]===false)return;
   const v=docs[i].slice(s.start,s.end);
   if(learn(s.type,v,s.sure))return;
   if(['PERSON','ORG'].includes(s.type)&&phrase.test(v)&&v.length>=6&&(s.detector!=='ner'||s.score>=.8))phrases.set(v,s.type);
  }));
  // Short names of companies and domains. They share the label of the full name, as long as
  // only one full name gives that short name.
  const names=new Map(),call=(type,v,client)=>{
   const r=policy[type]===false?null:KnownNames.root(type,v);if(!r)return;
   const full=v.includes('@')?v.split('@').at(-1):v,own=type==='CLIENT'?{type,client:client||r}:type==='ORG'?{type,canon:v}:{type:'DOMAIN',canon:type==='DOMAIN'||v.includes('@')?low(full):r},old=names.get(r);
   if(!old)names.set(r,own);
   else if(type==='CLIENT')names.set(r,own);
   else if(old.type===own.type&&type!=='CLIENT'&&low(old.canon)!==low(own.canon))old.canon=r;
   else if(old.type==='ORG'&&own.type==='DOMAIN')names.set(r,own);
  };
  // Of a model only an organization counts, when it is sure of it.
  evidence.forEach(([t,v,kind])=>{if(kind!=='model'||t==='ORG')call(t,v)});
  all.forEach((spans,i)=>spans.forEach(s=>{if(!s.hex&&(s.detector!=='ner'||s.type==='ORG'&&s.score>=.8))call(s.type,docs[i].slice(s.start,s.end),s.client)}));
  for(const [alias,group] of policy.catalog?.entries||[])call('CLIENT',alias,group);
  docs.forEach((text,i)=>{
   const spans=all[i],found=[],heads=Fields.headsWithin(text);let at=0;
   KnownNames.each(text,names,(start,end,own,whole)=>{
    const v=text.slice(start,end);
    // On its own an ordinary word in lower case is a word, and the name of a field stays.
    const before=text.slice(Math.max(0,start-60),start),after=text.slice(end,end+80);
    if(whole&&own.type!=='CLIENT'&&v===low(v)&&Lexicon.known(v)||/^[\p{L}\d_.-]*(?:\s?(?:=|:(?![:\d\\/]))|"\s?:)/u.test(after)&&!/^[\p{L}\d_.-]*:\s/u.test(after)||/<\/?[\w:.-]*$/.test(before)&&/^[\w:.-]*(?:\s+[\w:.-]+\s*=|\s*\/?>)/.test(after))return;
    found.push({type:own.type,start,end,part:true,...(own.client&&{client:own.client}),...(own.canon&&{canon:own.canon})});
   });
   if(numbers.size)for(const m of text.matchAll(/(?<![\w.@\\/$%&+-])\d{5,7}(?![\w@\\/%-]|[.,:]\d)/g))if(numbers.has(m[0])&&Slots.single(text,m.index,m.index+m[0].length))found.push({type:'USER',start:m.index,end:m.index+m[0].length,number:true});
   if(single.size||exact.size)for(const m of text.matchAll(/[\p{L}\d_$-]+(?:\.[\p{L}\d_$-]+)*/gu)){
    const take=(v,start,tail)=>{const t=single.get(low(v))||exact.get(v);if(t)found.push({type:t,start,end:start+v.length,tail});return !!t};
    // "704188: good morning" in quotes is what someone said.
    if(/^\d{8,9}$/.test(m[0])&&single.get(m[0])==='USER'&&/(?:^|["\n\]] ?)$/.test(text.slice(Math.max(0,m.index-2),m.index))&&/^: \p{L}/u.test(text.slice(m.index+m[0].length,m.index+m[0].length+3))){found.push({type:'USER',start:m.index,end:m.index+m[0].length,tail:true});continue}
    if(take(m[0],m.index))continue;
    // larkspur_sw5_20260325, larkspur-backup: a known name with a date or a kind of copy behind it.
    const tail=/^(.{4,}?)[_-](?:\d{4,14}|\d{4}-\d\d-\d\d|bak|backup|old|new|copy|kopie|export|log|tmp)$/.exec(m[0]);if(tail&&take(tail[1],m.index,true))continue;
    if(!m[0].includes('.'))continue;
    let p=m.index;for(const part of m[0].split('.')){if(part.length>=5)take(part,p);p+=part.length+1}
   }
   if(phrases.size&&phrases.size<=2000)for(const [v,t] of phrases)for(let a=text.indexOf(v);a>=0;a=text.indexOf(v,a+v.length))found.push({type:t,start:a,end:a+v.length});
   const added=[];
   for(const f of found.sort((a,b)=>a.start-b.start||b.end-a.end)){
    while(at<spans.length&&spans[at].end<=f.start)at++;
    if(spans[at]?.start<f.end||added.at(-1)?.end>f.start||heads.length&&heads.some(h=>h[0]<f.end&&h[1]>f.start))continue;
    const before=text[f.start-1]||'',after=text.slice(f.end,f.end+3);
    if(f.part?policy.keep?.(text.slice(f.start,f.end)):(f.number?/[\p{L}\d_@]/u:/[\p{L}\d_@[]/u).test(before)||(f.tail?false:/^(?:[\p{L}\d_@]|\s?[=:](?!\d)|"\s?:)/u.test(after))||policy.keep?.(text.slice(f.start,f.end)))continue;
    added.push({...f,field:'Repeated identity'});
   }
   if(added.length)all[i]=spans.concat(added).sort((a,b)=>a.start-b.start);
  });
  return names;
 }
 return {link};
})();
