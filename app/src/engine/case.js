
'use strict';
const CaseTools = (() => {
  const customers=typeof module!=='undefined' ? require('./customers.js') : CustomerNames;
  const mask = typeof module!=='undefined' ? require('../mask.js') : LogMasker;
  const ids = typeof module!=='undefined' ? require('./identity.js') : IdentityRules;
  const soc = typeof module!=='undefined' ? require('./soc.js') : SocFields;
  const label=/\[[A-Z0-9]+_(?:IP)?\d{3,}\]/g;
  const fields=/\b(password|secret|authorization|access_token|api[_-]?key|client_secret|user(?:name)?|srcuser|dstuser|account|host(?:name)?|company|customer(?:ref|_id)|klantnummer|tenant_?id|organization|organisation|device|devid|devname|domain|full_name|person|email)["']?[ \t]*[:=][ \t]*("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}]+)/gi;
  const types={USER:/^(?:user(?:name)?|srcuser|dstuser|account)$/i,HOST:/^(?:host(?:name)?|device|devid|devname)$/i,
    ORG:/^(?:company|organi[sz]ation)$/i,CUSTOMER:/^(?:customer.*|klant.*)$/i,GUID:/^tenant/i,PERSON:/^(?:person|full_name)$/i,
    EMAIL:/^email$/i,DOMAIN:/^domain$/i};
  // Separate output scan. Keep counts after clipping the UI sample.
  function audit(text, policy, dictionary=new Map()) {
    const groups=new Map(), lines=[0], flagged=new Set();
    for (let i=0;i<text.length;i++) if(text[i]==='\n') lines.push(i+1);
    function flag(type,start,end,scope=type,level) {
      const raw=text.slice(start,end);
      if(!raw || /^\[(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\](?::\d+)?$/.test(raw)) return;
      if(ids.benign(raw)||level!=='Blocked'&&policy.keep?.(raw)||(/USER|PERSON/.test(scope)&&ids.genericUser(raw))||/^NT (?:AUTHORITY|SERVICE)\\/i.test(text.slice(start,start+13)))return;
      const status=level?level:policy[scope]===false?'Excluded':type.endsWith('SECRET')?'Blocked':'Review';
      const location=start+'/'+end+'/'+scope;
      if(flagged.has(location))return;
      flagged.add(location);
      const k=status+' · '+type;
      if (!groups.has(k)) groups.set(k,{status,type,count:0,items:[]});
      const g=groups.get(k);g.count++;
      if(g.items.length>=100) return;
      let a=0,b=lines.length;
      while(a+1<b){const m=(a+b)>>1;if(lines[m]<=start)a=m;else b=m;}
      g.items.push({line:a+1,start,end});
    }
    // Independent check after substitution. Compare the output directly to
    // original account tokens, including omitted selections, without using ML.
    for(const f of OutputVerifier.scan(text))flag(f.type,f.start,f.end,f.type,f.level);
    const residual=XDR.scan(text);
    CompanyClues.each(text,policy.companies,m=>{
      if(!residual.inHeader(m.start,m.end))flag('Possible company',m.start,m.end,m.type);
    });
    for(const at of residual.issues)flag('Check XDR CSV layout',at,at+1);
    for(const f of residual.spans)if(!mask.parseIP(text.slice(f.start,f.end)))flag('Visible '+f.type,f.start,f.end,f.type);
    for(const m of text.matchAll(/[\p{L}\d_$@.-]+/gu)){
      const t=policy.originalAccounts?.get(m[0].toLowerCase());
      if(t&&!residual.inHeader(m.index,m.index+m[0].length)&&text[m.index-1]!=='[')
        flag('Original '+t,m.index,m.index+m[0].length,t);
    }
    for(const m of text.matchAll(/\b(?:user[ _]?name|account[ _]?name|effective[ _]?user)\s*['"]?\s*[:=]\s*["']*([\p{L}\d_.-]+\\+[\p{L}\d_.$-]+)/giu))
      flag('Unmasked domain account',m.index+m[0].length-m[1].length,m.index+m[0].length,'USER');
    for(const h of IC.inspect(text).hits){
      if(!mask.parseIP(text.slice(h.start,h.end)))flag(h.type,h.start,h.end);
    }
    customers.each(text,policy.catalog,m=>{
      if(!/^\[[A-Z0-9]+_(?:IP)?\d{3,}\]/.test(text.slice(Math.max(0,m.start-1),m.end+42)))
        flag('Known customer',m.start,m.end);
    });
    // Clues to unknown names are review suggestions only.
    for(const m of text.matchAll(/\b(?:customer(?:[ _-]?name)?|client(?:[ _-]?name)?|klant(?:naam)?|tenant(?:[ _-]?name)?)["']?[ \t]*(?:[:=]|\bis\b|\bwas\b|[ \t])[ \t]*("[^"\r\n]+"|'[^'\r\n]+'|[^\s,;}]+)/gi)){
      const end=m.index+m[0].length,trim=/^["']/.test(m[1])?1:0;
      flag('Possible customer',end-m[1].length+trim,end-trim);
    }
    for (const m of text.matchAll(fields)) {
      let raw=m[2],end=m.index+m[0].length,start=end-raw.length;
      if (/^["']/.test(raw)){start++;end--;}
      const t=Object.keys(types).find(k=>types[k].test(m[1]))||'SECRET';
      const addr=mask.parseIP(text.slice(start,end));
      flag(t,start,end,t==='SECRET'?t:addr?.scope||t);
    }
    for(const m of text.matchAll(/(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)|(?<![\w:])[\da-f:]{2,45}(?![\w:])/gi)) {
      if(!/[.:]/.test(m[0])) continue;
      const addr=mask.parseIP(m[0]);
      if(addr&&!residual.inTech(m.index,m.index+m[0].length))flag(addr.type,m.index,m.index+m[0].length,addr.scope);
    }
    for(const m of text.matchAll(/[\w.+%-]{1,128}@[\w.-]{1,255}\.[a-z]{2,63}\b/gi)) flag('EMAIL',m.index,m.index+m[0].length);
    ids.scan(text,policy.known,m=>flag(m.type,m.start,m.end,m.scope||m.type));
    for (const m of text.matchAll(/\b(?:B\.?V\.?|N\.?V\.?|Ltd|GmbH|Inc)\b/gi)) {
      const before=text.slice(Math.max(0,m.index-90),m.index);
      const name=before.match(/(?:[\p{Lu}][\p{L}\d&.-]*[ \t]+){1,4}$/u);
      if(name) flag('ORG',m.index-name[0].length,m.index+m[0].length);
    }
    for(const m of text.matchAll(/[\p{L}\d_.@-]{3,}/gu)) {
      const t=dictionary.get(m[0]);
      if(t && text[m.index-1]!=='[' && !/^\s*[:=]/.test(text.slice(m.index+m[0].length,m.index+m[0].length+6)))
        flag('Repeated '+t,m.index,m.index+m[0].length,t);
    }
    const vendor=soc.scan(text);
    for(const f of vendor.issues) flag(f.label,f.start,Math.min(text.length,f.start+1));
    for(const f of vendor.identities) flag(f.category.toUpperCase(),f.start,f.end);
    return [...groups.values()];
  }
  // Values the analyst needs to share, such as attacker infrastructure. A domain
  // also covers its subdomains, a network in CIDR notation covers its addresses.
  function keeper(list='') {
    const clean=v=>v.trim().toLowerCase().replace(/^hxxp/,'http').replace(/\[\.\]|\(\.\)|\[dot\]/g,'.').replace(/^https?:\/\//,'').replace(/\/$/,'');
    const exact=new Set(),nets=[],domains=[];
    for(const row of String(list).split(/\r?\n/)) {
      const v=clean(row);if(v.length<3)continue;
      const net=/^([\d.]+|[\da-f:]+)\/(\d{1,3})$/.exec(v),base=net&&mask.parseIP(net[1]);
      if(base){const bits=base.hex.length*4-Number(net[2]);if(bits>=0)nets.push([base.hex.length,BigInt(bits),BigInt('0x'+base.hex)>>BigInt(bits)]);continue}
      const ip=mask.parseIP(v);exact.add(ip?ip.hex:v);
      if(!ip&&/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(v))domains.push('.'+v);
    }
    if(!exact.size&&!nets.length)return null;
    return value=>{
      const v=clean(value),ip=mask.parseIP(v);
      if(ip)return exact.has(ip.hex)||nets.some(([w,s,n])=>w===ip.hex.length&&BigInt('0x'+ip.hex)>>s===n);
      return exact.has(v)||domains.some(d=>v.endsWith(d)&&!v.includes('@'));
    };
  }
  const wordy=k=>k.slice(k.indexOf('/')+1).toLowerCase();
  const limits={chars:67108864,matches:1500000};
  // One example line per template, most varied text first. The caller sends these to
  // the external model and passes the answers back as options.answers.
  function plan(docs, terms=[], options={}) {
    const known=new Set(),found=new Map();
    for(const text of docs)ids.collect(text,known);
    const policy={...options,plan:found,catalog:customers.compile(options.customerNames),keep:keeper(options.keep),strict:true,extended:true,SECRET:true,hybrid:true,workspace:{},known};
    policy.companies=CompanyClues.compile(docs,policy.catalog);
    for(const text of docs)mask.find(text,terms,policy);
    // Sentences and unknown words first. Pure field syntax rarely holds a new name.
    const weight=k=>(k.match(/(?<![\p{L}\d_])\p{Lu}?\p{Ll}{2,}(?= )/gu)||[]).length;
    return [...found].map(([key,v])=>({key,...v,w:weight(key)})).sort((a,b)=>b.w-a.w||b.n-a.n);
  }
  const answered=(planned,hits)=>new Map(planned.slice(0,hits.length).map((p,i)=>[p.key,{slots:p.slots,hits:hits[i]}]));
  function process(docs, terms=[], options={}, progress=()=>{}, saved=null) {
    // A credential can equal a username or appear again without its field name.
    // Repeat with the known credentials until none remains visible or reversible.
    let secretValues=new Set(options.secretValues);
    const mlCache=options.mlCache||new Map();
    for(let pass=0;pass<4;pass++) {
      const run=pass_(docs,terms,{...options,secretValues,mlCache},progress,saved);
      if(!run.repeat)return run;
      secretValues=run.repeat;
    }
    throw RangeError('Could not separate credentials from other values. Remove the credentials first.');
  }
  function pass_(docs, terms, options, progress, saved) {
    if(!docs.length||docs.length>64||docs.reduce((a,t)=>a+t.length,0)>limits.chars)
      throw RangeError('Use up to 64 documents and 64 MiB total.');
    const known=new Set(), reserved=new Set(), dictionary=new Map(),originalAccounts=new Map();
    const workspace={reserved,labels:new Map((saved?.labels||[]).map(([k,v])=>[k.startsWith('MAC/')?'MAC/'+k.slice(4).replace(/[^\da-f]/gi,''):k.startsWith('EMAIL/')?'EMAIL/'+k.slice(6).toLowerCase():k,v])),networks:new Map(saved?.networks),counters:new Map(saved?.counters)};
    progress(2,'Indexing addresses');
    for(const text of docs) {
      ids.collect(text,known);for(const [v,t] of XDR.scan(text).accounts)originalAccounts.set(v,t);
      for(const [x] of text.matchAll(label)) reserved.add(x);
    }
    // Parts of one large file announce every label-like text up front.
    if(options.reserved) for(const x of options.reserved) reserved.add(x);
    else for(const x of workspace.labels.values()) if(reserved.has(x)) throw RangeError('Input contains a label from this project. Start a new project to avoid collisions.');
    const policy={...options,keep:keeper(options.keep),originalAccounts,catalog:customers.compile(options.customerNames),strict:true,extended:true,SECRET:true,hybrid:!!options.hybrid,workspace,known};
    policy.companies=CompanyClues.compile(docs,policy.catalog);
    let count=0;
    const secrets=new Set();
    const found=docs.map((text,i)=>{
      progress(5+Math.floor(50*i/docs.length),'Scanning file '+(i+1)+' / '+docs.length);
      return mask.find(text,terms,{...policy,additional:options.remoteHits?.[i]||[],reportML:f=>progress(5+Math.floor(50*(i+f)/docs.length),'Local ML · File '+(i+1)+' / '+docs.length+' · '+Math.floor(f*100)+'%'),rejected:new Set(options.rejections?.[i])});
    });
    progress(56,'Linking identities');
    Entities.link(docs,found,policy);
    const results=docs.map((text,i)=>{
      progress(57+Math.floor(8*i/docs.length),'Masking file '+(i+1)+' / '+docs.length);
      const r=mask.mask(text,terms,{...policy,spans:found[i],omit:new Set(options.omit?.[i])});
      const learned=[];
      let delta=0;
      for(const s of r.spans){
        if(s.detector==='ner')learned.push({engine:s.engine||'Context',start:s.start,end:s.end,output:s.start+delta,label:s.label,score:s.score});
        delta+=s.label.length-(s.end-s.start);
        if(s.quoted)delta+=2;
      }
      count+=r.spans.length;
      if(count>limits.matches) throw RangeError('More than 1,500,000 matches. Split the project.');
      for(const s of r.spans) {
        const val=text.slice(s.start,s.end);
        if(s.type==='SECRET') secrets.add(val);
        else if(!s.hex && val.length>=3) dictionary.set(val,s.type);
      }
      return {reviewSpans:r.spans.map(s=>({type:s.type,start:s.start,end:s.end,label:s.label,field:s.field,agreement:s.agreement,scope:s.scope,origin:s.origin,ml:s.detector==="ner",engine:s.engine||"Context",score:s.score})),vendorReview:r.review,learned,text:r.text,counts:r.counts,pairs:[...r.mapping.originals],quoted:[...(r.mapping.quoted||[])]};
    });
    // Do not export identities that also occur as exact credential values.
    const lower=new Set([...secrets].map(v=>v.toLowerCase()));
    let conflict=results.some(r=>r.pairs.some(([,values])=>values.some(v=>secrets.has(v))));
    for(const v of secrets)if(!conflict&&v.length>=6)conflict=results.some(r=>{
      for(let at=r.text.indexOf(v);at>=0;at=r.text.indexOf(v,at+1))
        if(!/[\p{L}\d]/u.test(r.text[at-1]||'')&&!/[\p{L}\d]/u.test(r.text[at+v.length]||''))return true;
      return false;
    });
    if(conflict){
      const all=new Set([...options.secretValues,...secrets]);
      if(all.size>options.secretValues.size)return {repeat:all};
    }
    for(const key of [...workspace.labels.keys()])if(lower.has(wordy(key)))workspace.labels.delete(key);
    if(options.secretValues.size&&!options.reserved)results[0].vendorReview=[...results[0].vendorReview,'A credential was reused elsewhere in this project. Every match is redacted'];
    // Very short credentials match ordinary words, so they ask for review only.
    for(const s of secrets) if(s.length>=3) dictionary.set(s,s.length<6?'short credential':'SECRET');
    for(const [i,r] of results.entries()) {
      progress(65+Math.floor(34*i/docs.length),'Verifying file '+(i+1)+' / '+docs.length);
      // Preserve the rc.3 vendor warnings independently of the broader scan.
      // The worker may return results only after every document passes both stages.
      r.findings=audit(r.text,policy,dictionary);
      r.verified=true;
    }
    progress(100,'Review ready');
    return {results,secrets:[...new Set([...options.secretValues,...secrets])],seed:{labels:[...workspace.labels],networks:[...workspace.networks],counters:[...workspace.counters]}};
  }
  function mapping(r) {
    const map=new Map(r.pairs.map(([k,vs])=>[k,vs[0]]));
    map.originals=new Map(r.pairs);map.quoted=new Set(r.quoted);return map;
  }
  function smart(text,results) {
    if(text.length>262144) throw RangeError('Response too long.');
    const lookup=new Map();
    for(const r of results) for(const [k,vs] of r.pairs) {
      if(k.startsWith('[SECRET_')) continue;
      if(!lookup.has(k))lookup.set(k,new Map());
      const n=lookup.get(k);for(const v of vs) n.set(v,(n.get(v)||0)+1);
    }
    const stats={exact:0,normalized:0,unknown:0,ambiguous:0};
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
  const meaning={en:{IP:'IPv4 address',IPV6:'IPv6 address',USER:'account',HOST:'host',DOMAIN:'domain',EMAIL:'email address',PERSON:'person',ORG:'organization',CLIENT:'customer',LOCATION:'location',FIREWALL:'firewall',SERIAL:'device serial number',MAC:'MAC address',SID:'Windows SID',GUID:'GUID'},
    nl:{IP:'IPv4-adres',IPV6:'IPv6-adres',USER:'account',HOST:'systeem',DOMAIN:'domein',EMAIL:'e-mailadres',PERSON:'persoon',ORG:'organisatie',CLIENT:'klant',LOCATION:'locatie',FIREWALL:'firewall',SERIAL:'serienummer',MAC:'MAC-adres',SID:'Windows-SID',GUID:'GUID'}};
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
  return {plan,answered,process,audit,smart,mapping,legend,handover};
})();
if(typeof module!=='undefined') module.exports=CaseTools;

