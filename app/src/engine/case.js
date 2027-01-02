
'use strict';
// Runs a project of one or more documents. Analysis, masking and the final check are
// separate steps: analyze() once, finish() as often as the reviewer changes a choice.
const CaseTools = (() => {
  const label=/\[[A-Z0-9]+_(?:IP)?\d{3,}\]/g;
  const limits={documents:64,chars:67108864,matches:1500000};
  // Values the analyst needs to share, such as attacker infrastructure. A domain
  // also covers its subdomains, a network in CIDR notation covers its addresses.
  function keeper(list='') {
    const clean=v=>v.trim().toLowerCase().replace(/^hxxp/,'http').replace(/\[\.\]|\(\.\)|\[dot\]/g,'.').replace(/^https?:\/\//,'').replace(/\/$/,'');
    const exact=new Set(),nets=[],domains=[];
    for(const row of String(list).split(/\r?\n/)) {
      const v=clean(row);if(v.length<3)continue;
      const net=/^([\d.]+|[\da-f:]+)\/(\d{1,3})$/.exec(v),base=net&&LogMasker.parseIP(net[1]);
      if(base){const bits=base.hex.length*4-Number(net[2]);if(bits>=0)nets.push([base.hex.length,BigInt(bits),BigInt('0x'+base.hex)>>BigInt(bits)]);continue}
      const ip=LogMasker.parseIP(v);exact.add(ip?ip.hex:v);
      if(!ip&&/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(v))domains.push('.'+v);
    }
    if(!exact.size&&!nets.length)return null;
    return value=>{
      const v=clean(value),ip=LogMasker.parseIP(v);
      if(ip)return exact.has(ip.hex)||nets.some(([w,s,n])=>w===ip.hex.length&&BigInt('0x'+ip.hex)>>s===n);
      return exact.has(v)||domains.some(d=>v.endsWith(d)&&!v.includes('@'));
    };
  }
  function check(docs) {
    if(!docs.length||docs.length>limits.documents||docs.reduce((a,t)=>a+t.length,0)>limits.chars)
      throw RangeError('Use up to 64 documents and 64 MiB total.');
  }
  // Settings that every step shares. Derived from the input, so it can be rebuilt.
  function policyFor(docs, options) {
    const known=new Set(),originalAccounts=new Map();
    for(const text of docs){IdentityRules.collect(text,known);for(const [v,t] of XDR.scan(text).accounts)originalAccounts.set(v,t)}
    const catalog=CustomerNames.compile(options.customerNames);
    return {...options,known,originalAccounts,catalog,keep:keeper(options.keep),companies:CompanyClues.compile(docs,catalog),strict:true,extended:true,SECRET:true,hybrid:!!options.hybrid};
  }
  // One example piece per template, most varied text first, for the external model.
  function plan(docs, terms=[], options={}) {
    // The same steps as in processing: a credential that returns without its field name
    // changes the pieces, so the plan repeats until no new credential turns up.
    let found,secretValues=new Set(options.secretValues);
    const shared=policyFor(docs,{...options,hybrid:true});
    for(let pass=0;pass<4;pass++){
      found=new Map();
      const spans=docs.map(text=>LogMasker.find(text,terms,{...shared,plan:found,secretValues,workspace:{}})),secrets=new Set();
      docs.forEach((text,i)=>{for(const s of spans[i])if(s.type==='SECRET')secrets.add(text.slice(s.start,s.end))});
      const all=new Set([...secretValues,...secrets]);
      if(all.size===secretValues.size||!docs.some((text,i)=>reused(text,spans[i],secrets)))break;
      secretValues=all;
    }
    // Sentences and unknown words first. Pure field syntax rarely holds a new name.
    const weight=k=>(k.match(/(?<![\p{L}\d_])\p{Lu}?\p{Ll}{2,}(?= )/gu)||[]).length;
    return [...found].map(([key,v])=>({key,...v,w:weight(key)})).sort((a,b)=>b.w-a.w||b.n-a.n);
  }
  const answered=(planned,hits)=>planned.slice(0,hits.length).reduce((map,p,i)=>Templates.store(map,p,hits[i]),new Map());

  // Detect, link and label. The result is a snapshot that finish() never changes.
  function analyze(docs, terms=[], options={}, progress=()=>{}, saved=null) {
    check(docs);
    const started=Date.now();
    // A credential can equal a username or appear again without its field name.
    // Repeat with the known credentials until none remains visible or reversible.
    let secretValues=new Set(options.secretValues);
    const mlCache=options.mlCache||new Map();
    for(let pass=0;pass<4;pass++) {
      const cover=RunStatus.coverage(),run=detect(docs,terms,{...options,secretValues,mlCache,coverage:cover},progress,saved);
      if(run.repeat){secretValues=run.repeat;continue}
      const stats=RunStatus.summary(cover,{embedded:!!options.hybrid,model:options.model,documents:docs.length,durationMs:Date.now()-started+(options.model?.durationMs||0),cancelled:options.cancelled});
      return {...run,coverage:stats,cover};
    }
    throw RangeError('Could not separate credentials from other values. Remove the credentials first.');
  }
  function detect(docs, terms, options, progress, saved) {
    const reserved=new Set();
    for(const text of docs)for(const [x] of text.matchAll(label))reserved.add(x);
    const tidy=k=>k.startsWith('MAC/')?'MAC/'+k.slice(4).replace(/[^\da-f]/gi,''):k.startsWith('EMAIL/')?'EMAIL/'+k.slice(6).toLowerCase():k;
    const workspace={reserved,labels:new Map((saved?.labels||[]).map(([k,v])=>[tidy(k),v])),networks:new Map(saved?.networks),counters:new Map(saved?.counters)};
    // Parts of one large file announce every label-like text up front.
    if(options.reserved) for(const x of options.reserved) reserved.add(x);
    else for(const x of workspace.labels.values()) if(reserved.has(x)) throw RangeError('Input contains a label from this project. Start a new project to avoid collisions.');
    progress(2,'Indexing addresses');
    const policy={...policyFor(docs,options),workspace},secrets=new Set();
    const spans=docs.map((text,i)=>{
      progress(5+Math.floor(50*i/docs.length),'Scanning file '+(i+1)+' / '+docs.length);
      return LogMasker.find(text,terms,{...policy,additional:options.remoteHits?.[i]||[],reportML:f=>progress(5+Math.floor(50*(i+f)/docs.length),'Local ML · File '+(i+1)+' / '+docs.length+' · '+Math.floor(f*100)+'%')});
    });
    if(spans.reduce((n,s)=>n+s.length,0)>limits.matches) throw RangeError('More than 1,500,000 matches. Split the project.');
    progress(56,'Linking identities');
    Entities.link(docs,spans,policy);
    docs.forEach((text,i)=>{
      LogMasker.label(text,spans[i],policy);
      for(const s of spans[i])if(s.type==='SECRET')secrets.add(text.slice(s.start,s.end));
    });
    // Do not export identities that also occur as exact credential values.
    const all=new Set([...options.secretValues,...secrets]);
    if(all.size>options.secretValues.size&&docs.some((text,i)=>reused(text,spans[i],secrets)))return {repeat:all};
    const lower=new Set([...all].map(v=>v.toLowerCase()));
    for(const key of [...workspace.labels.keys()])if(lower.has(key.slice(key.indexOf('/')+1).toLowerCase()))workspace.labels.delete(key);
    const notes=docs.map(text=>/\b(?:amsi_event|script_engine\s*:|script_block\s*:)/i.test(text)?['Review embedded script literals for sensitive values before sharing']:[]);
    if(options.secretValues.size&&!options.reserved)notes[0].push('A credential was reused elsewhere in this project. Every match is redacted');
    const plain=s=>({type:s.type,start:s.start,end:s.end,label:s.label,quoted:s.quoted||'',field:s.field,agreement:s.agreement,scope:s.scope,origin:s.origin,ml:s.detector==='ner',engine:s.engine||'Context',score:s.score,...(s.part&&{part:true}),sure:!!s.sure,hex:s.hex});
    return {spans:spans.map(list=>list.map(plain)),notes,secrets:[...all],seed:{labels:[...workspace.labels],networks:[...workspace.networks],counters:[...workspace.counters]}};
  }
  // Is a credential still readable or reversible outside its own spans?
  function reused(text, spans, secrets) {
    if(spans.some(s=>s.type!=='SECRET'&&secrets.has(text.slice(s.start,s.end))))return true;
    const own=new Set(spans.filter(s=>s.type==='SECRET').map(s=>s.start));
    for(const v of secrets)if(v.length>=6)for(let at=text.indexOf(v);at>=0;at=text.indexOf(v,at+1))
      if(!own.has(at)&&!/[\p{L}\d]/u.test(text[at-1]||'')&&!/[\p{L}\d]/u.test(text[at+v.length]||'')&&!spans.some(s=>s.type==='SECRET'&&s.start<=at&&s.end>=at+v.length))return true;
    return false;
  }
  // Apply a snapshot. skip holds span indexes per document that stay visible. The same
  // snapshot and choices always give the same text; no detector runs here.
  function finish(docs, snapshot, options={}, skip=[], progress=()=>{}) {
    const secrets=new Set(snapshot.secrets),dictionary=new Map(),off=type=>options[type]===false;
    const results=docs.map((text,i)=>{
      progress(60+Math.floor(10*i/docs.length),'Masking file '+(i+1)+' / '+docs.length);
      // An output that lost its structure stops the whole project, so nothing of it can be used.
      try{return Review.render(text,snapshot.spans[i],skip[i]?.length?new Set(skip[i]):null)}
      catch(e){if(e instanceof RangeError&&docs.length>1)throw RangeError('Document '+(i+1)+': '+e.message);throw e}
    });
    results.forEach((r,i)=>{for(const s of r.reviewSpans)if(s.type!=='SECRET'&&!['IP','IPV6','DATE','MONEY','LICENSE','INCIDENT'].includes(s.type)){
      const v=docs[i].slice(s.start,s.end),k=v.toLowerCase();if(v.length>=4&&v.length<=80&&(!s.ml||!dictionary.has(k)))dictionary.set(k,{type:s.type,exact:s.ml?v:null});
    }});
    const catalog=CustomerNames.compile(options.customerNames),keep=keeper(options.keep);
    results.forEach((r,i)=>{
      progress(70+Math.floor(29*i/docs.length),'Checking file '+(i+1)+' / '+docs.length);
      // The check reads the finished text, not the analysis.
      r.findings=OutputCheck.run(r.text,{visible:r.visible,keep,dictionary,secrets,catalog,off});
      r.vendorReview=snapshot.notes[i]||[];
      r.verified=true;
      // Line of the first text that belongs to no known source or field, or 0.
      r.unknownLine=KnownSource.firstUnknown(r.text);
      r.status=RunStatus.of(snapshot.coverage,r.findings,r.reviewSpans.length,r.unknownLine>0);
    });
    progress(100,'Review ready');
    const total=RunStatus.of(snapshot.coverage,results.flatMap(r=>r.findings),results.reduce((n,r)=>n+r.reviewSpans.length,0),results.some(r=>r.unknownLine>0));
    return {results,coverage:snapshot.coverage,status:total,secrets:snapshot.secrets,seed:snapshot.seed};
  }
  function process(docs, terms=[], options={}, progress=()=>{}, saved=null) {
    return finish(docs,analyze(docs,terms,options,progress,saved),options,[],progress);
  }
  function mapping(r) {
    const map=new Map(r.pairs.map(([k,vs])=>[k,vs[0]]));
    map.originals=new Map(r.pairs);map.quoted=new Set(r.quoted);return map;
  }
  function smart(text,results) {
    if(text.length>262144) throw RangeError('Response too long.');
    const lookup=new Map();
    for(const r of results) for(const [k,vs] of r.pairs) {
      if(!lookup.has(k))lookup.set(k,new Map());
      const n=lookup.get(k);for(const v of vs) n.set(v,(n.get(v)||0)+1);
    }
    const stats={exact:0,normalized:0,unknown:0};
    const regex=/(?<![\p{L}\d_])(?:\[([a-z]+\d*)[ _-]+(ip)?(\d{3,})\]|([a-z]+\d*)[ _-]+(ip)?(\d{3,}))(?![\p{L}\d_])/giu;
    let size=text.length;
    const preview=text.replace(regex,(raw,a,b,c,d,e,f)=>{
      const key=('['+(a||d)+'_'+(b||e||'')+(c||f)+']').toUpperCase();
      const values=lookup.get(key);
      if(!values){stats.unknown++;return raw;}
      // Spellings of one linked entity are equal. Use the most frequent one.
      stats[raw===key?'exact':'normalized']++;
      const v=[...values].sort((a,b)=>b[1]-a[1])[0][0];
      if((size+=v.length)>4194304)throw RangeError('Preview too large.');
      return v;
    });
    return {preview,stats};
  }
  // Explains labels to a recipient without any original value.
  const meaning={en:{IP:'IPv4 address',IPV6:'IPv6 address',USER:'account',HOST:'host',DOMAIN:'domain',EMAIL:'email address',PERSON:'person',ORG:'organization',CLIENT:'customer',LOCATION:'location',FIREWALL:'firewall',SERIAL:'device serial number',MAC:'MAC address',SID:'Windows SID',GUID:'GUID',ACCOUNT:'cloud account number'},
    nl:{IP:'IPv4-adres',IPV6:'IPv6-adres',USER:'account',HOST:'systeem',DOMAIN:'domein',EMAIL:'e-mailadres',PERSON:'persoon',ORG:'organisatie',CLIENT:'klant',LOCATION:'locatie',FIREWALL:'firewall',SERIAL:'serienummer',MAC:'MAC-adres',SID:'Windows-SID',GUID:'GUID',ACCOUNT:'cloudaccountnummer'}};
  const scopes={en:{PRIVATE:'private',PUBLIC:'public',SPECIAL:'special purpose'},nl:{PRIVATE:'intern',PUBLIC:'publiek',SPECIAL:'speciaal gebruik'}};
  function legend(results,index,lang='en') {
    const rows=new Map();
    for(const s of results[index].reviewSpans){
      if(s.type==='SECRET')continue;
      const x=rows.get(s.label)||{label:s.label,types:new Set(),scope:s.scope,hits:0};
      x.types.add(s.type);x.hits++;rows.set(s.label,x);
    }
    return [...rows.values()].map(x=>({label:x.label,hits:x.hits,
      meaning:[...x.types].map(t=>meaning[lang][t]||t.toLowerCase()).join(' / ')+(x.scope?', '+scopes[lang][x.scope]:'')}));
  }
  function handover(results,index,lang='en') {
    const dutch=lang==='nl',rows=legend(results,index,lang);
    return (dutch?'Deze log is gepseudonimiseerd. Hetzelfde label staat steeds voor dezelfde waarde. [REDACTED] is een verwijderd geheim. Gebruik de labels letterlijk in je antwoord.\n\nLegenda:\n':
      'This log is pseudonymized. The same label always stands for the same value. [REDACTED] is a removed credential. Repeat labels exactly in your answer.\n\nLegend:\n')+
      rows.map(r=>r.label+' '+r.meaning+' ('+r.hits+'x)').join('\n')+'\n\nLog:\n'+results[index].text;
  }
  return {plan,answered,analyze,finish,process,smart,mapping,legend,handover,limits};
})();
