// Reads named values in the notations that logs use, without judging them. Each visit
// gets {key, value, start, loose}. loose: the end of the value is a guess, because the
// notation has no closing mark. Offsets refer to the text as given.
const Fields=(()=>{
 const generic=/^(?:name|naam|id|handle|value|waarde|label|alias|code|login|display_?name|short_?name|host_?name|key|ref|reference|referentie|nr|no|number|nummer|uid|nick|nick_?name)$/i;
 // The name of a list is the name of its members: users, policies.
 const member=k=>k.replace(/(?<=id|Id|ID|nr|Nr)s$/,'').replace(/(?<=[a-z]{3})ies$/,'y').replace(/(?<=[a-z]{3})(?<!s)s$/,'');
 function json(text,plain){
  // A general name gets the name of the object around it as well.
  const owners=new Map(),listed=[];
  if(text.includes('"'))owned(text,(owner,name,value,start,number,item)=>{if(item){listed.push({key:owner,value,start,number:true});return}owners.set(start,owner);if(!number||/^\d{4,18}$/.test(value))plain({key:owner,inner:name,value,start,...(number&&{number:true})})});
  for(const f of listed)plain(f);
  const visit=f=>{const owner=owners.get(f.start);plain(owner===undefined?f:{...f,owner})};
  for(const m of text.matchAll(/"([^"\\\r\n]{1,64})"\s*:\s*(?:"((?:[^"\\]|\\.)*)"|\[((?:\s*"(?:[^"\\]|\\.)*"\s*,?){1,200})\s*\])/g)){
   if(m[2]!==undefined){visit({key:m[1],value:m[2],start:m.index+m[0].length-1-m[2].length});continue}
   const base=m.index+m[0].lastIndexOf(m[3]);
   for(const x of m[3].matchAll(/"((?:[^"\\]|\\.)*)"/g))visit({key:member(m[1]),value:x[1],start:base+x.index+1});
  }
  // {"name":"borrower","value":"x"}: the name of the field is a value itself.
  for(const m of text.matchAll(/"(?:name|naam|key|field|label|attribute|param|property)"\s*:\s*"([^"\\\r\n]{2,48})"\s*,\s*"(?:value|val|content|waarde)"\s*:\s*(?:"((?:[^"\\]|\\.)*)"|(\d{4,18})(?=\s*[,}]))/g)){const v=m[2]??m[3];plain({key:m[1],value:v,start:m.index+m[0].length-v.length-(m[2]!==undefined?1:0),...(m[3]&&{number:true})})}
  // A list of numbers: "present":[704188,58123].
  for(const m of text.matchAll(/"([^"\\\r\n]{2,64})"\s*:\s*\[((?:\s*(?:\d{4,18}|"\d{4,18}")\s*,?){1,200})\s*\]/g)){
   const base=m.index+m[0].lastIndexOf(m[2]);for(const x of m[2].matchAll(/(?<!")\b\d{4,18}\b(?!")/g))visit({key:member(m[1]),value:x[0],start:base+x.index,number:true});
  }
  for(const m of text.matchAll(/"([^"\\\r\n]{2,64})"\s*:\s*\[([^[\]{}]{1,4000})\]/g))if(/(?:^|,)\s*-?\d/.test(m[2])&&/"/.test(m[2]))for(const x of m[2].matchAll(/"((?:[^"\\]|\\.)*)"/g))visit({key:member(m[1]),value:x[1],start:m.index+m[0].length-1-m[2].length+x.index+1});
  // A number without quotes. Only an account or a customer can be one.
  for(const m of text.matchAll(/"([^"\\\r\n]{2,64})"\s*:\s*(\d{4,18})(?=\s*[,}\]])/g))visit({key:m[1],value:m[2],start:m.index+m[0].length-m[2].length,number:true});
 }
 // The value of a general name inside an object belongs to the object: {"requestedBy":
 // {"handle":"x"}} holds the handle of the one who requested. A name that only groups other
 // names is skipped, on any depth and in lists. visit(owner, name, value, start, number).
 const grouping=/^(?:profile|data|attributes?|attr|details?|info|meta(?:data)?|values?|items?|entry|entries|object|properties|props|fields?|content|payload|body|record|records|result|results|self|main|primary|current|x|v|d)$/i;
 function owned(text,visit){
  if(!/[{[]/.test(text))return;
  let mixed=null,stack=[],name='',last='';const words=/"((?:[^"\\\r\n]|\\.)*)"|[{}[\],:]|(?<![\w.+-])-?\d+(?:\.\d+)?(?![\w.])|\n(?=\{")/g;
  for(let m;m=words.exec(text);){
   const t=m[0];
   if(t==='\n'){stack=[];name='';continue}
   if(t==='{'||t==='['){if(stack.length<64)stack.push(name||(last==='['||last===','?stack.at(-1)||'':''));name='';last=t;continue}
   if(t==='}'||t===']'){stack.pop();name='';last=t;continue}
   if(t===','||t===':'){if(t===',')name='';last=t;continue}
   const text1=m[1]!==undefined;
   if(text1&&/^\s*:/.test(text.slice(words.lastIndex,words.lastIndex+8))){name=m[1].slice(0,64);last='name';continue}
   if(name&&generic.test(name)&&stack.length>1&&last===':'){
    let k=stack.length-1;while(k>0&&(!stack[k]||grouping.test(stack[k])||generic.test(stack[k])))k--;
    if(stack[k]&&!grouping.test(stack[k]))visit(member(stack[k]),name,text1?m[1]:t,m.index+(text1?1:0),!text1);
   }
   // A list that mixes texts and numbers: "members":["kvermond",704188].
   if(!name&&stack.length&&stack.at(-1)&&(last==='['||last===',')&&!text1&&/^\d{4,18}$/.test(t))visit(member(stack.at(-1)),'',t,m.index,true,true);
   last='value';
  }
 }
 // The last element in front of a place that is still open there.
 function around(before){
  const open=[];
  for(const m of before.matchAll(/<(\/)?([A-Za-z][\w:.-]{0,60})(?:\s[^<>]*?)?(\/)?>/g))if(m[1]){const k=open.lastIndexOf(m[2]);if(k>=0)open.length=k}else if(!m[3])open.push(m[2]);
  while(open.length&&(grouping.test(open.at(-1))||generic.test(open.at(-1))))open.pop();
  return open.at(-1)||'';
 }
 function xml(text,visit){
  if(!/<\/?[A-Za-z]/.test(text))return;
  for(const m of text.matchAll(/<([A-Za-z][\w:.-]{0,60})(\s[^<>]{0,400})?>([^<>]{1,200})(?=<\/\1\s*>)/g)){
   const named=/\s(?:name|key|field|id)\s*=\s*["']([^"']{2,60})["']/i.exec(m[2]||'');
   const start=m.index+m[0].length-m[3].length,key=named&&!/^(?:td|th|div|span|p)$/i.test(m[1])?named[1]:m[1];
   // <assignee><alias>x</alias></assignee>: the element around it tells whose alias it is.
   const owner=generic.test(key)?around(text.slice(Math.max(0,m.index-2000),m.index)):'';
   if(owner)visit({key:owner,inner:key,value:m[3],start,...(/^\d+$/.test(m[3])&&{number:true})});
   visit({key,value:m[3],start,...(owner&&{owner})});
  }
  for(const m of text.matchAll(/<([A-Za-z][\w:.-]{0,60})\s([^<>]{1,800})/g)){
   const list=[...m[2].matchAll(/([A-Za-z_][\w:.-]{0,60})\s*=\s*(?:"([^"]*)"|'([^']*)')/g)],at=x=>m.index+m[0].length-m[2].length+x.index+x[0].length-1-(x[2]??x[3]).length;
   const label=list.find(x=>/^(?:name|naam|key|field)$/i.test(x[1])),content=list.find(x=>/^(?:value|val|content)$/i.test(x[1]));
   for(const x of list){
    const value=x[2]??x[3];
    if(x===content&&label)visit({key:label[2]??label[3],value,start:at(x)});
    else if(/^(?:name|naam|id)$/i.test(x[1]))visit({key:m[1],inner:x[1],value,start:at(x)});
    else visit({key:x[1],value,start:at(x)});
   }
  }
 }
 const word='[A-Za-z\\u00c0-\\u024f][\\w\\u00c0-\\u024f.-]{0,40}';
 // key=value, key="value", key: value, key = value, key >> value. A key has up to four words.
 // An open value is read up to 2,000 characters, or a long line would take quadratic time.
 const pair=new RegExp('(?<![\\w\\u00c0-\\u024f.%&?/\\\\"\'<-])('+word+'(?:[ ]'+word+'){0,3})(\\t*[ ]{0,24}(?:(?:\\.[ ]?){3,60}[ ]{0,24})?(?::=|=|:|>>|=>)[ \\t]*)(?:"([^"\\r\\n\\u2028]*)"|\'([^\'\\r\\n\\u2028]*)\'|([^\\s"\'=:<>{}[\\]|;,][^\\r\\n\\u2028]{0,2000}))','g');
 function pairs(text,visit){
  for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   const line=row[0];
   if(line.length>200000||!/[=:]|>>/.test(line))continue;
   // Between semicolons or pipes a value may hold spaces: bedrijf=Vlier Foods;status=ok.
   // key:value key:value, without blanks around the colon.
   const close=(line.match(/(?:^|\s)[A-Za-z][\w.-]*:(?=[^\s/:])/g)||[]).length>1;
   const wide=!/"/.test(line)&&(line.match(/(?:[;|]|>>)\s*[\w.-]+=/g)||[]).length>1;
   pair.lastIndex=0;
   for(let m;m=pair.exec(line);){
    let key=m[1],value=m[3]??m[4],loose=false,start,tight1=false;
    if(value===undefined){
     // An unquoted value ends at a separator. After a tight "=" it is one word.
     const tight=m[2]==='='||close&&m[2]===':',rest=m[5];loose=!tight;tight1=m[2]==='=';
     value=tight?(wide?/^(?:(?!>>)[^;|])+/:/^[^\s"',;|&\])}>]+/).exec(rest)?.[0].trimEnd()||'':/^[^|;\t\])}>"]*?(?=\s{2,}|\s*[|;\t\])}>"]|,\s|\s+[\w.-]+=|\s+[A-Z][\w/-]*(?: [A-Z][\w/-]*){0,3}:\s|\s*$)/.exec(rest)?.[0]??rest;
     // operator_name=Quirine Vermond next=1: a full name without quotes, up to the next field.
     if(tight&&!wide&&/^\p{Lu}\p{Ll}/u.test(value)){const full=/^\p{Lu}\p{Ll}[\p{L}'\u2019-]*(?: (?:van|de|der|den|ter|ten|el|al|von|la|le|di|da|dos)){0,3}(?: \p{Lu}[\p{L}'\u2019-]+){1,2}(?=\s+[\w.-]+=|\s*$)/u.exec(rest);if(full&&(r=>r?.type==='USER'||r?.type==='PERSON'||/name|naam/i.test(key))(Roles.about(key)))value=full[0]}
     start=row.index+m.index+m[0].length-rest.length;
     // "annotations: deployed-by: mbos": the value is a field of its own.
     if(!tight&&/^[\w.-]+(?: [\w.-]+){0,2}:\s/.test(rest)){pair.lastIndex=m.index+m[0].length-rest.length;continue}
     // "Mila Bos (mbos)" belongs together.
     if(!tight&&/\([\w.\\$-]+$/.test(value)&&rest[value.length]===')')value+=')';
     pair.lastIndex=m.index+m[0].length-rest.length+Math.max(1,tight?value.length:/^\S+/.exec(rest)[0].length);
    }else start=row.index+m.index+m[0].length-1-value.length;
    if(m[2]==='=')key=key.split(' ').at(-1);
    if(value.trim()&&!/^\/\//.test(value))visit({key,value,start,loose,tight:m[2]==='='});
    // "Systems touched: a, b": a list behind a field for machines or people.
    if(loose&&/^[\w.$-]+$/.test(value)&&/^, ?[\w.$-]+(?=,|\s*$|\s{2})/.test(line.slice(start-row.index+value.length))&&/^(?:HOST|USER)$/.test(Roles.field(key)?.type||'')){let at=start-row.index+value.length;for(let n=0,x;n<50&&(x=/^(, ?)([\w.$-]+)(?=,|\s*$|\s{2})/.exec(line.slice(at,at+80)));n++){visit({key,value:x[2],start:row.index+at+x[1].length,loose:false});at+=x[0].length}pair.lastIndex=Math.max(pair.lastIndex,at)}
    // key=a,b,c: every part is a value of the same field.
    if(tight1&&/^,[\w.-]+(?=[,\s]|$)(?![\w.-]*=)/.test(line.slice(start-row.index+value.length))){let at=start-row.index+value.length;for(let n=0,x;n<50&&(x=/^,([\w.-]+)(?=[,\s]|$)/.exec(line.slice(at,at+80)))&&!/^,[\w.-]+=/.test(line.slice(at,at+80));n++){visit({key,value:x[1],start:row.index+at+1,loose:false,tight:true});at+=x[0].length}}
   }
  }
 }
 // Columns that repeat their name in capitals: "LOGIN mbos   STATUS OK". And options of
 // a command: --user mbos, -ComputerName maple.
 function labelled(text,visit){
  for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   const line=row[0];if(line.length>4000)continue;
   if(/\S {2,}\S/.test(line)){
    const list=[...line.matchAll(/(?<=^|\s{2})([A-Z][A-Z_-]{2,24}) ((?:[^\s=:]\S*)(?: \S+)*?)(?=\s{2,}|\s*$)/g)];
    if(list.length>1)for(const m of list)visit({key:m[1].toLowerCase(),value:m[2],start:row.index+m.index+m[0].length-m[2].length});
   }
   if(/\s-{1,2}[A-Za-z]/.test(line))for(const m of line.matchAll(/(?<=\s)-{1,2}([A-Za-z][\w-]{2,30})[ =]["']?([^\s"'-][^\s"']*)/g))visit({key:m[1]==='as'?'run as':m[1].replace(/^(host|node|user|server|computer)s$/i,'$1'),value:m[2],start:row.index+m.index+m[0].length-m[2].length,option:true});
  }
 }
 // ?terminal=x&cashier=y in an address.
 function query(text,visit){
  if(text.includes('='))for(const m of text.matchAll(/(?<=[?&])([A-Za-z][\w.-]{1,40})=([^&\s"'<>#]{1,200})(?=[&\s"'<>#]|$)/g))visit({key:m[1],value:m[2],start:m.index+m[0].length-m[2].length,tight:true});
 }
 function each(text,visit){json(text,visit);xml(text,visit);pairs(text,visit);labelled(text,visit);query(text,visit)}
 // Cells below a header, for the final check. The header has at least one column whose
 // name is known, and the next row has as many cells. named gets the columns of a header.
 function table(text,visit,named){
  if(/"[^"]*[\r\n]/.test(text)){
   const names=[],cells=[];let lines=false;
   if(LogFormats.table(text,(r,c,a,b)=>{const v=text.slice(a,b),t=v.trim();if(!r)names.push([t,a+v.indexOf(t)]);else if(/[\r\n]/.test(v))lines=true;else if(t&&names[c])cells.push({key:names[c][0],value:t,start:a+v.indexOf(t),cell:true,row:r})})&&lines&&names.every(([n])=>/^[\p{L}_][\p{L}\d_ ./()#-]{0,47}$/u.test(n))){
    // The names of the columns can return further down.
    const again=new Map();for(const c of cells)again.set(c.row,(again.get(c.row)??0)+(c.value===c.key?1:names.length));
    if(named){for(const [key,start] of names)named({key,start});for(const c of cells)if(again.get(c.row)===names.length&&c.value===c.key)named({key:c.key,start:c.start})}
    for(const c of cells)if(!(again.get(c.row)===names.length&&c.value===c.key))visit(c);
    return;
   }
  }
  let header=null;
  // Names that nobody knows can be a header as well: single words without digits above a row
  // that holds numbers, dates or masked values.
  const above=(names,line,sep)=>names.length>2&&names.every(n=>/^[\p{L}][\p{L}_ .-]{1,30}$/u.test(n)&&n.split(' ').length<4)&&names.some(n=>Roles.field(n))&&!names.some(n=>GivenNames.has(n.split(' ')[0].toLowerCase()))&&line!==undefined&&(r=>r.length===names.length&&r.filter(c=>/\d|\[[A-Z]+_|@/.test(c[1])).length>=names.length/3)(cut(line,sep));
  const cut=(line,sep)=>{
   if(sep==='  ')return [...line.matchAll(/\S+(?: \S+)*/g)].map(x=>[x.index,x[0]]);
   let at=0,rows=[];const re=sep===','||sep===';'?new RegExp('(?:^|'+sep+')(?:"((?:[^"]|"")*)"|([^'+sep+']*))','g'):null;
   if(re){for(const m of line.matchAll(re)){const v=m[1]??m[2]??'';rows.push([m.index+m[0].length-v.length-(m[1]!==undefined?1:0),v])}}
   else for(const c of line.split(sep)){const q=/^"[^"]*"$/.test(c)?1:0;rows.push([at+q,q?c.slice(1,-1):c]);at+=c.length+1}
   return sep==='|'&&/^\s*\|.*\|\s*$/.test(line)?rows.slice(1,-1):rows;
  };
  const lines=[...text.matchAll(/[^\r\n\u2028]+/g)];
  for(const [at,m] of lines.entries()){
   const line=m[0];if(line.length>4000){header=null;continue}
   if(/^[\s|:+-]*-{2,}[\s|:+-]*$/.test(line))continue;
   if(header){
    const row=cut(line,header.sep);
    if(row.length===header.names.length&&row.every(([,v],k)=>v.trim()===header.names[k])){if(named)row.forEach(([i,v],k)=>named({key:header.names[k],start:m.index+i+v.indexOf(header.names[k])}));continue}
    if(row.length===header.names.length){row.forEach(([i,v],k)=>{const t=v.trim();if(t)visit({key:header.names[k],value:t,start:m.index+i+v.indexOf(t),cell:true})});continue}
    header=null;
   }
   for(const sep of ['\t','|',';','~','^',',','  ']){
    if(!line.includes(sep))continue;
    const cells=cut(line,sep),names=cells.map(c=>c[1].trim());
    if(names.length<2||names.length<3&&!names.every(n=>Roles.field(n))||!names.every(n=>/^[\p{L}_][\p{L}\d_ ./()#-]{0,47}$/u.test(n))||new Set(names).size!==names.length||names.filter(n=>Roles.field(n)).length<Math.min(2,names.length/2)&&!above(names,lines[at+1]?.[0],sep))continue;
    header={sep,names};if(named)cells.forEach(([i,v],k)=>named({key:names[k],start:m.index+i+v.indexOf(names[k])}));break;
   }
  }
 }
 // The names of columns, as sorted ranges. They describe the table and hold no value.
 function heads(text){
  const list=[];if(/[,;\t|~^]| {2}/.test(text)&&/[\r\n\u2028]/.test(text))table(text,()=>{},({key,start})=>list.push([start,start+key.length]));
  return list.sort((a,b)=>a[0]-b[0]);
 }
 // The same for tables that are packed in another notation. The last text is remembered.
 let lastText=null,lastHeads=[];
 function headsWithin(text,depth=0){
  if(!depth&&text===lastText)return lastHeads;
  const list=heads(text),inner=depth<5&&LogFormats.unpack(text);
  if(inner)for(const [a,b] of headsWithin(inner.text,depth+1)){const p=inner.place(a,b);if(p)list.push(p)}
  list.sort((a,b)=>a[0]-b[0]);if(!depth){lastText=text;lastHeads=list}
  return list;
 }
 return {each,table,heads,headsWithin,generic:k=>generic.test(k)};
})();
