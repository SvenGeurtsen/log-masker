// Cortex process-event CSV. Offsets refer to the unmodified source, even inside
// quoted multiline fields. Never interpret or execute the recorded commands.
const XDR=(()=>{
 const key=s=>s.trim().toLowerCase().replace(/[\s_-]+/g,'');
 const token=/^\[(?:[A-Z0-9]+_\d+|REDACTED)\]$/;
 function* records(s){
  let i=s.charCodeAt(0)===65279?1:0;
  while(i<s.length){
   const start=i,fields=[];let malformed=false;
   while(true){
    const quoted=s[i]==='"';if(quoted)i++;
    const a=i;
    if(quoted){
     while(i<s.length){
      if(s[i]!=='"'){i++;continue}
      if(s[i+1]!=='"')break;
      i+=2;
     }
    }else while(i<s.length&&!/[,\r\n]/.test(s[i]))i++;
    const b=i;
    if(fields.length<512)fields.push({start:a,end:b,value:s.slice(a,b)});
    else malformed=true;
    if(quoted){
     if(s[i]!=='"')malformed=true;else i++;
     while(/[ \t]/.test(s[i]||''))i++;
     if(s[i]==='\\'&&(!s[i+1]||/[\r\n]/.test(s[i+1])))i++;
    }
    if(s[i]===','){i++;continue}
    if(i<s.length&&!/[\r\n]/.test(s[i])){malformed=true;while(i<s.length&&!/[\r\n]/.test(s[i]))i++}
    break;
   }
   yield {start,end:i,fields,malformed};
   while(i<s.length&&/[\r\n]/.test(s[i]))i++;
  }
 }
 function scan(s){
  const spans=[],headers=[],barriers=[],technical=[],issues=[],ranges=[],accounts=new Map(),eventIds=new Map();
  const add=(type,v,a,field)=>{
   const clean=v.trim();a+=v.indexOf(clean);
   if(!clean||token.test(clean)||/^(?:-|n\/a|unknown|null|none)$/i.test(clean))return;
   if(type==='USER'){
    const du=/^([^\\\r\n]+)(\\+)([^\\\r\n]+)$/.exec(clean);
    if(du){add('DOMAIN',du[1],a,field);add('USER',du[3],a+du[1].length+du[2].length,field);return}
    if(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean))type='EMAIL';
   }
   if((type==='EVENT'||type==='INSTANCE')&&!/^[a-z0-9+/_=-]{12,}$/i.test(clean))return;
   if(type==='EVENT'||type==='INSTANCE')eventIds.set(clean,type);
   if((type==='USER'||type==='DOMAIN')&&clean.length>=3)accounts.set(clean.toLowerCase(),type);
   spans.push({type,start:a,end:a+clean.length,field});
  };
  const kv=/\b((?:actor_effective_|actor_process_|effective_|target_|source_|initiated_by_)?user_?name|account_name|user_domain|domain_name|agent_hostname|endpoint_name|host_name|computer_name|event_id|cid|(?:[a-z_]+_)?instance_id)\b["']?[ \t]*[:=][ \t]*["']{0,2}([\p{L}\p{N}_.@+$\\\/=-]+)/giu;
  for(const m of s.matchAll(kv)){
   const k=m[1].toLowerCase(),v=m[2];
   if(v==='-'||/^(?:[a-z_]+)\s*:/i.test(s.slice(m.index+m[0].length-v.length,m.index+m[0].length+6)))continue;
   const type=k==='event_id'?'EVENT':k==='cid'||k.endsWith('instance_id')?'INSTANCE':k.includes('domain')?'DOMAIN':/host|computer|endpoint/.test(k)?'HOST':'USER';
   if((type==='INSTANCE'||type==='EVENT')&&!/[:=][ \t]*["']/.test(m[0])&&/^\d+$/.test(v)&&s[m.index-1]==='"')continue;
   add(type,v,m.index+m[0].length-v.length,k);
  }
  let header;
  if(/(?:user[ _]?name|action[ _]?type|event[ _]?id|initiated by|description)/i.test(s)&&s.includes(',')){
   for(const row of records(s)){
    const f=row.fields;
    if(f.length<2)continue;
    const names=f.map(c=>key(c.value));
    if(names.includes('description')&&names.some(k=>['username','eventid','initiatedby','actiontype'].includes(k))&&names.some(k=>['timestamp','pid','tid','actiontype','cgotype','initiatedby','eventtype'].includes(k))){
      header=names;headers.push([row.start,row.end]);ranges.push([row.start,row.end]);continue;
    }
    if(!header)continue;
    ranges.push([row.start,row.end]);
    if(row.malformed||f.length!==header.length)issues.push(row.start);
    f.forEach((c,j)=>{
     const k=header[j]||'',v=c.value;
     if(!v)return;
     const t=({username:'USER',user:'USER',account:'USER',domain:'DOMAIN',userdomain:'DOMAIN',hostname:'HOST',endpointname:'HOST',agenthostname:'HOST',eventid:'EVENT',instanceid:'INSTANCE',cid:'INSTANCE',password:'SECRET',token:'SECRET',apikey:'SECRET',secret:'SECRET'})[k];
     if(typeof t==='string')add(t,v,c.start,k);
     if(k==='description'&&!/\b(?:event_id|instance_id|actor_type|user_name|process_image_path|script_engine|telem_bit_mask)\s*:/i.test(v))return;
     if(k==='description'||/^(?:timestamp|pid|tid|initiatedby|eventtype|eventsubtype|actiontype|action|category|eventcategory|eventname|event|type|imagepath|processpath|processname|processimagepath|executablepath|commandline|processcommandline|originalcommandline|sha1|sha256|md5|hash|eventid|integritylevel|integrity|cgotype|impersonated|injectedcodeexecution|rpcopnum|rpcinterfaceuuid|rpcinterfacename|cgo|actorprocessname|signer|signature|actorprocessimagepath)$/.test(k)||/^(?:N\/A|Yes|No|Medium Integrity|High Integrity|Local Process|Process Start)$/i.test(v)){
       barriers.push([c.start,c.end]);
     }
    });
   }
  }
  for(const m of s.matchAll(/(?<![\w])(?:0x)?(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![\w])|\b(?:file_info_file_version|file_version|product_version|image_version)\s*[:=]\s*[\d.]+(?:\s*\([\w.-]+\))?|\b(?:microsoft corporation|microsoft windows|microsoft windows publisher)\b/gi))technical.push([m.index,m.index+m[0].length]);
  for(const m of s.matchAll(/(?:\b(?:content|script_block|script_content|command_line|original_command_line|script_engine|process_image_path|canonized_process_image_path|cwd)\s*:\s*|(?:^|[\s"'])[$][\w]+\s*=)[^\r\n]*/g))barriers.push([m.index,m.index+m[0].length]);
  // Explicit identities take precedence over a technical context. Never treat
  // a .NET namespace, method, or file extension as a DNS name.
  for(const m of s.matchAll(/\b(?:(?:system|io|microsoft|management|windows|text|security|collections|reflection|convert|net|runtime)\.[a-z_][\w.]*|(?<![\w.-])[\w.-]{1,255}\.(?:exe|dll|ps1|psm1|cmd|bat|pdb|sys|vbs|msi))\b/gi)){
   if(/^(?:system|io|microsoft|management|windows|text|security|collections|reflection|convert|net|runtime)\./i.test(m[0])&&!/^(?:system\.(?:io|text|net|collections|management|security|reflection|runtime)|io\.(?:compression|file|memorystream)|microsoft\.powershell|management\.automation|windows\.powershell)\b/i.test(m[0])&&s[m.index-1]!=='[')continue;
   technical.push([m.index,m.index+m[0].length]);
  }
  if(eventIds.size){
   for(const hit of s.matchAll(/[A-Za-z0-9+_/-]{10,}={0,2}/g)){
    const type=eventIds.get(hit[0]);
    if(type)spans.push({type,start:hit.index,end:hit.index+hit[0].length,field:'Repeated XDR ID'});
   }
  }
  if(accounts.size){
   for(const m of s.matchAll(/[\p{L}\p{N}_$@.-]+/gu)){
    const t=accounts.get(m[0].toLowerCase());
    if(!t||/^\s*[:=]/.test(s.slice(m.index+m[0].length,m.index+m[0].length+8))||s[m.index-1]==='[')continue;
    if(!/[\\/@]/.test(s[m.index-1]||'')&&!/[\\]/.test(s[m.index+m[0].length]||'')&&!/\d/.test(m[0]))continue;
    spans.push({type:t,start:m.index,end:m.index+m[0].length,field:'Repeated identity'});
   }
  }
  function inside(pairs){
   const sorted=pairs.slice().sort((a,b)=>a[0]-b[0]),all=[];
   for(const p of sorted){const last=all.at(-1);if(last&&last[1]>=p[0])last[1]=Math.max(last[1],p[1]);else all.push([...p])}
   return (a,b)=>{let l=0,h=all.length;while(l<h){const mid=(l+h)>>1;if(all[mid][1]<=a)l=mid+1;else h=mid}return l<all.length&&all[l][0]<b};
  }
  return {spans,headers,technical,barriers,issues,accounts,inHeader:inside(headers),inRow:inside(ranges),inTech:inside(technical)};
 }
 return {scan};
})();

