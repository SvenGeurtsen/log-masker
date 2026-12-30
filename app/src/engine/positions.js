// Learns from what the project already shows. A column, a phrase or a person that is
// known in one line tells what the same place holds in another line.
const Positions=(()=>{
 const plain=s=>s.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase();
 const particle=/^(?:van|de|der|den|het|ter|ten|te|el|al|von|la|le|di|da|'t)$/i;
 const token=/(?<![\p{L}\d_.@\\/$%&-])[\p{L}][\p{L}\d_-]*(?:\.[\p{L}\d_-]+)*(?![\p{L}\d_@\\]|\.[\p{L}\d]|\s?=(?!=)|["']\s*:)/gu;
 // Text that may be a name when its place asks for one.
 const fits=v=>v.length>1&&v.length<64&&!Lexicon.certain(v)&&!Roles.fixed(v)&&!Roles.file(v)&&!Roles.term(v)&&!Roles.port(v)&&!/^[A-Z]+(?:_[A-Z]+)+$/.test(v)&&!/\.(?:exe|dll|sys|log|txt|xml|json|csv|conf|cfg|sh|ps1|py|js|service|socket|timer)$/i.test(v);
 function finder(spans){
  const list=spans.map(s=>[s.start,s.end]).sort((a,b)=>a[0]-b[0]);
  return (a,b)=>{let l=0,h=list.length;while(l<h){const m=(l+h)>>1;if(list[m][1]<=a)l=m+1;else h=m}return l<list.length&&list[l][0]<b};
 }
 // People and the usual ways to turn a name into an account.
 function people(docs,all){
  const accounts=new Set(),parts=new Set();
  const add=(first,last,whole)=>{
   const f=plain(first).replace(/[^a-z]/g,''),i=f[0];
   for(const l of new Set([plain(last).replace(/[^a-z]/g,''),plain(whole).replace(/[^a-z]/g,'')])){
    if(f.length<2||l.length<3)continue;
    for(const v of [f+l,i+l,l+i,l+f,f+l[0],f+l.slice(0,3)])if(v.length>4)accounts.add(v);
    for(const v of [f+'.'+l,i+'.'+l,l+'.'+f,l+'.'+i])accounts.add(v);
    for(let n=4;n<l.length;n++)accounts.add(l.slice(0,n)+i);
   }
   for(const w of [first,last])if(w.length>2)parts.add(w[0].toUpperCase()+w.slice(1));
   if(f.length>3)accounts.add(f);
  };
  docs.forEach((text,k)=>{for(const s of all[k]){
   const v=text.slice(s.start,s.end);
   if(s.type==='PERSON'&&(s.detector!=='ner'||s.score>=.6)){
    const w=v.split(/\s+/).filter(x=>/^\p{Lu}/u.test(x)||particle.test(x)),names=w.filter(x=>!particle.test(x));
    if(names.length>1&&names.length<5)add(names[0],names.at(-1),w.slice(1).join(''));
   }else if(s.type==='EMAIL'||s.type==='USER'){
    const m=/^([a-z]{3,})[._-]([a-z]{3,})(?:@|$)/i.exec(v);
    if(m&&!Lexicon.certain(m[1])&&!Lexicon.certain(m[2]))add(m[1],m[2],m[2]);
   }
  }});
  return {accounts,parts};
 }
 const account=v=>plain(v).replace(/^(?:ext|adm|admin|a|t[012]|sa|x|da|prv|priv)[._-]/,'').replace(/\d{1,4}$/,'').replace(/[_-]/g,'.');
 // The two words in front of a value, without numbers and with labels as their type.
 function phrase(text,at){
  const line=text.slice(Math.max(0,at-60),at).split(/[\r\n\u2028]/).at(-1),w=line.replace(/\d+/g,'#').split(/\s+/).slice(-3);
  if(w.at(-1)==='')w.pop();else return null;
  const key=w.slice(-2).join(' ');
  return /\p{L}{2}/u.test(key)?key:null;
 }
 // Cells of rows with the same number of cells, per column. busy(a,b) skips known places.
 // loose: for the final check one known value in a column is enough to doubt its numbers.
 function columns(text,spans,fits,put,loose=false){
  const groups=new Map(),busy=finder(spans),types=new Map(spans.map(s=>[s.start,s]));
  for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   const line=row[0];if(line.length>4000)continue;
   let sep=['|','\t',';',','].find(x=>line.split(x).length>3);if(/^\s*[{[]/.test(line))continue;
   // Words in a row without separators, unless they make a sentence.
   if(!sep){const w=line.split(' ');if(w.length<4||w.length>24||w.filter(x=>Lexicon.small(x)).length>1)continue;sep=' '}
   const cells=line.split(sep),key=sep+cells.length;let at=row.index;
   const list=cells.map(c=>{const v=c.trim().replace(/^"|"$/g,''),x={v,start:at+c.indexOf(v)};at+=c.length+1;return x});
   (groups.get(key)||groups.set(key,[]).get(key)).push(list);
  }
  for(const [key,rows] of groups){
   if(rows.length<(key[0]===' '?3:2))continue;
   for(let k=0;k<rows[0].length;k++){
    const known={};let filled=0;
    for(const r of rows){const c=r[k],s=c.v&&types.get(c.start);if(c.v)filled++;if(s&&s.end===c.start+c.v.length)known[s.type]=(known[s.type]||0)+1}
    const [type,n]=Object.entries(known).sort((a,b)=>b[1]-a[1])[0]||[];
    if(!type||n<filled/4&&!(loose&&type==='USER'&&rows.length<200))continue;
    const few=n<filled/4;
    // A column of rules or jobs with one wrong guess in it.
    if(rows.filter(r=>r[k].v&&Roles.object(r[k].v)&&/[-_.]/.test(r[k].v)).length>=n)continue;
    rows.forEach((r,i)=>{const c=r[k];
     // The first row can hold the names of the columns.
     if(!i&&(Roles.field(c.v)||r.filter(x=>Roles.field(x.v)).length>1))return;
     // Some employers number their accounts: a long number among names is one of them.
     if(few&&!/^\d+$/.test(c.v))return;
     if(c.v&&(/^[\p{L}][\p{L}\d_.$-]*$/u.test(c.v)&&fits(c.v)||type==='USER'&&/^\d{4,9}$/.test(c.v)&&!Numbers.date(c.v))&&!busy(c.start,c.start+c.v.length))put(type,c.start,c.v)});
   }
  }
 }
 // Values behind the same words. places: words -> number per type.
 const collect=(text,spans,places)=>{for(const s of spans)if(s.type==='HOST'||s.type==='USER'){
  const key=phrase(text,s.start);if(!key)continue;
  const x=places.get(key)||{HOST:0,USER:0};x[s.type]++;places.set(key,x);
 }return places};
 function phrases(text,spans,places,fits,put){
  if(!places.size)return;
  const busy=finder(spans);
  for(const m of text.matchAll(token)){
   const v=m[0];if(v.length<3||/^\p{Lu}\p{Ll}+$/u.test(v)||!fits(v))continue;
   const key=phrase(text,m.index),x=key&&places.get(key);
   if(!x||x.HOST&&x.USER||busy(m.index,m.index+v.length))continue;
   if(Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+v.length,m.index+v.length+24)))continue;
   put(x.HOST?'HOST':'USER',m.index,v);
  }
 }
 // For the final check: readable text in a place where the same output has labels.
 function hints(text){
  const spans=[...text.matchAll(/\[(HOST|FIREWALL|USER|PERSON)_\d+\]/g)].map(m=>({type:m[1]==='FIREWALL'?'HOST':m[1],start:m.index,end:m.index+m[0].length})),out=[];
  if(!spans.length)return out;
  const put=(type,start,v)=>out.push({type,start,end:start+v.length});
  columns(text,spans,fits,put,true);phrases(text,spans,collect(text,spans,new Map()),fits,put);
  return out;
 }
 function learn(docs,all,policy){
  const wanted=t=>policy[t]!==false,{accounts,parts}=people(docs,all),added=docs.map(()=>[]);
  // The names of columns describe a table and are never a value.
  const heads=docs.map(text=>finder(Fields.headsWithin(text).map(([start,end])=>({start,end}))));
  const put=(i,type,start,v,field)=>{if(!heads[i](start,start+v.length)&&wanted(type)&&!policy.keep?.(v)&&!IdentityRules.genericUser(v))added[i].push({type,start,end:start+v.length,field})};
  // 1. Accounts and names that follow from a person in the project.
  if(accounts.size)docs.forEach((text,i)=>{
   const busy=finder(all[i]);
   for(const m of text.matchAll(token)){
    const v=m[0];if(v.length<3||busy(m.index,m.index+v.length))continue;
    const own=account(v);
    if(/^[^A-Z]*$|^[A-Z]\p{Ll}+[A-Z]/u.test(v)&&(accounts.has(own)||accounts.has(own.replace(/\./g,''))&&own.replace(/\./g,'').length>5)&&(/[\d._-]/.test(v)||!Lexicon.known(v)||Lexicon.name(v)))put(i,'USER',m.index,v,'Account of a known person');
    else if(parts.has(v)&&(Lexicon.name(v)||!Lexicon.known(v))&&!/^\s?[:=]\s?\S*[=]/.test(text.slice(m.index+v.length,m.index+v.length+3)))put(i,'PERSON',m.index,v,'Part of a known name');
   }
  });
  // 2. Columns without a header: other rows show what a column holds.
  docs.forEach((text,i)=>{if(all[i].some(s=>s.type==='HOST'||s.type==='USER'))columns(text,all[i],fits,(type,start,v)=>{if(type==='HOST'||type==='USER')put(i,type,start,v,'Same column')})});
  // 3. The same words in front of a value.
  const places=new Map();docs.forEach((text,i)=>collect(text,all[i],places));
  const name=v=>fits(v)&&(/[\d_.-]/.test(v)||!Lexicon.known(v)||Roles.theme(v));
  docs.forEach((text,i)=>phrases(text,all[i],places,name,(type,start,v)=>put(i,type,start,v,'Same place')));
  added.forEach((list,i)=>{
   if(!list.length)return;
   const busy=finder(all[i]);let end=-1;const extra=[];
   for(const s of list.sort((a,b)=>a.start-b.start||b.end-a.end))if(s.start>=end&&!busy(s.start,s.end)){extra.push(s);end=s.end}
   all[i]=all[i].concat(extra).sort((a,b)=>a.start-b.start);
  });
 }
 return {learn,hints};
})();
