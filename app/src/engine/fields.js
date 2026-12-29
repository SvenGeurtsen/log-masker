// Reads named values in the notations that logs use, without judging them. Each visit
// gets {key, value, start, loose}. loose: the end of the value is a guess, because the
// notation has no closing mark. Offsets refer to the text as given.
const Fields=(()=>{
 const generic=/^(?:name|naam|id|handle|value|waarde|label|alias|code|login|display_?name|short_?name|host_?name)$/i;
 // The name of a list is the name of its members: users, policies.
 const member=k=>k.replace(/(?<=id|Id|ID|nr|Nr)s$/,'').replace(/(?<=[a-z]{3})ies$/,'y').replace(/(?<=[a-z]{3})(?<!s)s$/,'');
 function json(text,visit){
  for(const m of text.matchAll(/"([^"\\\r\n]{1,64})"\s*:\s*(?:"((?:[^"\\]|\\.)*)"|\[((?:\s*"(?:[^"\\]|\\.)*"\s*,?){1,200})\s*\])/g)){
   if(m[2]!==undefined){visit({key:m[1],value:m[2],start:m.index+m[0].length-1-m[2].length});continue}
   const base=m.index+m[0].lastIndexOf(m[3]);
   for(const x of m[3].matchAll(/"((?:[^"\\]|\\.)*)"/g))visit({key:member(m[1]),value:x[1],start:base+x.index+1});
  }
  // A list of numbers: "present":[704188,58123].
  for(const m of text.matchAll(/"([^"\\\r\n]{2,64})"\s*:\s*\[((?:\s*(?:\d{4,18}|"\d{4,18}")\s*,?){1,200})\s*\]/g)){
   const base=m.index+m[0].lastIndexOf(m[2]);for(const x of m[2].matchAll(/(?<!")\b\d{4,18}\b(?!")/g))visit({key:member(m[1]),value:x[0],start:base+x.index,number:true});
  }
  // A number without quotes. Only an account or a customer can be one.
  for(const m of text.matchAll(/"([^"\\\r\n]{2,64})"\s*:\s*(\d{4,18})(?=\s*[,}\]])/g))visit({key:m[1],value:m[2],start:m.index+m[0].length-m[2].length,number:true});
  // {"requestedBy":{"handle":"x"}}: the outer name tells whose handle it is.
  for(const m of text.matchAll(/"([^"\\\r\n]{2,48})"\s*:\s*\[?\s*\{(?=([^{}[\]]{1,2000}))/g))
   for(const x of m[2].matchAll(/"(\w{2,14})"\s*:\s*"((?:[^"\\]|\\.)*)"/g))
    if(generic.test(x[1]))visit({key:member(m[1]),inner:x[1],value:x[2],start:m.index+m[0].length+x.index+x[0].length-1-x[2].length});
  // The same with a number: "actor":{"id":73960718}.
  for(const m of text.matchAll(/"([^"\\\r\n]{2,48})"\s*:\s*\[?\s*\{(?=([^{}[\]]{1,2000}))/g))
   for(const x of m[2].matchAll(/"(\w{2,14})"\s*:\s*(\d{4,18})(?=\s*(?:,|$))/g))
    if(/^(?:id|code|nr|no|number|nummer|login)$/i.test(x[1]))visit({key:member(m[1]),inner:x[1],value:x[2],start:m.index+m[0].length+x.index+x[0].length-x[2].length,number:true});
 }
 function xml(text,visit){
  if(!/<\/?[A-Za-z]/.test(text))return;
  for(const m of text.matchAll(/<([A-Za-z][\w:.-]{0,60})(\s[^<>]{0,400})?>([^<>]{1,200})(?=<\/\1\s*>)/g)){
   const named=/\s(?:name|key|field|id)\s*=\s*["']([^"']{2,60})["']/i.exec(m[2]||'');
   visit({key:named&&!/^(?:td|th|div|span|p)$/i.test(m[1])?named[1]:m[1],value:m[3],start:m.index+m[0].length-m[3].length});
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
 const pair=new RegExp('(?<![\\w\\u00c0-\\u024f.%&?/\\\\"\'<-])('+word+'(?:[ ]'+word+'){0,3})(\\t*[ ]{0,24}(?:=|:|>>|=>)[ \\t]*)(?:"([^"\\r\\n\\u2028]*)"|\'([^\'\\r\\n\\u2028]*)\'|([^\\s"\'=:<>{}[\\]|;,][^\\r\\n\\u2028]{0,2000}))','g');
 function pairs(text,visit){
  for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   const line=row[0];
   if(line.length>200000||!/[=:]|>>/.test(line))continue;
   // Between semicolons or pipes a value may hold spaces: bedrijf=Vlier Foods;status=ok.
   const wide=!/"/.test(line)&&(line.match(/(?:[;|]|>>)\s*[\w.-]+=/g)||[]).length>1;
   pair.lastIndex=0;
   for(let m;m=pair.exec(line);){
    let key=m[1],value=m[3]??m[4],loose=false,start;
    if(value===undefined){
     // An unquoted value ends at a separator. After a tight "=" it is one word.
     const tight=m[2]==='=',rest=m[5];loose=!tight;
     value=tight?(wide?/^(?:(?!>>)[^;|])+/:/^[^\s"',;|&\])}>]+/).exec(rest)?.[0].trimEnd()||'':/^[^|;\t\])}>"]*?(?=\s{2,}|\s*[|;\t\])}>"]|,\s|\s+[\w.-]+=|\s+[A-Z][\w/-]*(?: [A-Z][\w/-]*){0,3}:\s|\s*$)/.exec(rest)?.[0]??rest;
     start=row.index+m.index+m[0].length-rest.length;
     // "annotations: deployed-by: mbos": the value is a field of its own.
     if(!tight&&/^[\w.-]+(?: [\w.-]+){0,2}:\s/.test(rest)){pair.lastIndex=m.index+m[0].length-rest.length;continue}
     // "Mila Bos (mbos)" belongs together.
     if(!tight&&/\([\w.\\$-]+$/.test(value)&&rest[value.length]===')')value+=')';
     pair.lastIndex=m.index+m[0].length-rest.length+Math.max(1,tight?value.length:/^\S+/.exec(rest)[0].length);
    }else start=row.index+m.index+m[0].length-1-value.length;
    if(m[2]==='=')key=key.split(' ').at(-1);
    if(value.trim()&&!/^\/\//.test(value))visit({key,value,start,loose,tight:m[2]==='='});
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
 function each(text,visit){json(text,visit);xml(text,visit);pairs(text,visit);labelled(text,visit)}
 // Cells below a header, for the final check. The header has at least one column whose
 // name is known, and the next row has as many cells. named gets the columns of a header.
 function table(text,visit,named){
  if(/"[^"]*[\r\n]/.test(text)){
   const names=[],cells=[];let lines=false;
   if(LogFormats.table(text,(r,c,a,b)=>{const v=text.slice(a,b),t=v.trim();if(!r)names.push([t,a+v.indexOf(t)]);else if(/[\r\n]/.test(v))lines=true;else if(t&&names[c])cells.push({key:names[c][0],value:t,start:a+v.indexOf(t),cell:true})})&&lines&&names.every(([n])=>/^[\p{L}_][\p{L}\d_ ./()#-]{0,47}$/u.test(n))){
    if(named)for(const [key,start] of names)named({key,start});
    cells.forEach(visit);return;
   }
  }
  let header=null;
  const cut=(line,sep)=>{
   if(sep==='  ')return [...line.matchAll(/\S+(?: \S+)*/g)].map(x=>[x.index,x[0]]);
   let at=0,rows=[];const re=sep===','||sep===';'?new RegExp('(?:^|'+sep+')(?:"((?:[^"]|"")*)"|([^'+sep+']*))','g'):null;
   if(re){for(const m of line.matchAll(re)){const v=m[1]??m[2]??'';rows.push([m.index+m[0].length-v.length-(m[1]!==undefined?1:0),v])}}
   else for(const c of line.split(sep)){rows.push([at,c]);at+=c.length+1}
   return sep==='|'&&/^\s*\|.*\|\s*$/.test(line)?rows.slice(1,-1):rows;
  };
  for(const m of text.matchAll(/[^\r\n\u2028]+/g)){
   const line=m[0];if(line.length>4000){header=null;continue}
   if(/^[\s|:+-]*-{2,}[\s|:+-]*$/.test(line))continue;
   if(header){
    const row=cut(line,header.sep);
    if(row.length===header.names.length){row.forEach(([i,v],k)=>{const t=v.trim();if(t)visit({key:header.names[k],value:t,start:m.index+i+v.indexOf(t),cell:true})});continue}
    header=null;
   }
   for(const sep of ['\t','|',';','~','^',',','  ']){
    if(!line.includes(sep))continue;
    const cells=cut(line,sep),names=cells.map(c=>c[1].trim());
    if(names.length<2||names.length<3&&!names.every(n=>Roles.field(n))||!names.every(n=>/^[\p{L}_][\p{L}\d_ ./()#-]{0,47}$/u.test(n))||new Set(names).size!==names.length||names.filter(n=>Roles.field(n)).length<Math.min(2,names.length/2))continue;
    header={sep,names};if(named)cells.forEach(([i,v],k)=>named({key:names[k],start:m.index+i+v.indexOf(names[k])}));break;
   }
  }
 }
 return {each,table};
})();
