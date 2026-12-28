
'use strict';

// Parse individual fields without serializing the record. Offsets are UTF-16
// indices in the original text so quotes, separators and line endings survive.
const SocFields = (() => {
  function cells(line, offset) {
    const row = [];
    let i = 0;
    while (i <= line.length && row.length < 512) {
      const quoted = line[i] === '"';
      if (quoted) i++;
      const begin = i;
      while (i < line.length) {
        if (quoted && line[i] === '"') {
          if (line[i+1] !== '"') break;
          i += 2;
        } else if (!quoted && line[i] === ',') break;
        else i++;
      }
      row.push({value:line.slice(begin,i), start:offset+begin, end:offset+i});
      if (quoted && line[i++] !== '"') return [];
      if (i === line.length) return row;
      if (line[i++] !== ',') return [];
    }
    return [];
  }

  const when = /^\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d(?:\.\d+)?$/;
  const ipSlot = /^(?:(?:\d{1,3}\.){3}\d{1,3}|[\da-f]*:[\da-f:.]+|IP6?_[A-Z_]+|\[(?:IP(?:V6)?_\d+|NET\d+_IP\d+)\])$/i;
  const alias = /^(?:[A-Z]+_[A-Z_]+|\[[A-Z0-9]+_\d+\])$/;
  const technical = /^(?:[a-z][a-z0-9_-]{0,40}|\d+|0x[\da-f]+)$/i;
  const deviceKeys = new Map([['devname','device name'],['devid','device ID']]);
  const fortMeta = /^(?:eventtime|date|time|tz|logid|sessionid|srcport|dstport|proto|policyid|duration|sentbyte|rcvdbyte|transport)$/i;

  function scan(text) {
    const identities = [], protectedSpans = [], issues = [], formats = new Set();
    const protect = field => { if (field?.value) protectedSpans.push(field); };
    const field = (value,start) => ({value,start,end:start+value.length});
    function identity(f, category, label) {
      if (!f?.value || /^\s*(?:-|n\/a|unknown)?\s*$/i.test(f.value)) return;
      if (category === 'user') {
        const parts = /^([^\\]+)(\\+)([^\\]+)$/.exec(f.value);
        if (parts) {
          identity(field(parts[1], f.start),'domain','account domain');
          f = field(parts[3], f.end-parts[3].length);
        }
      }
      identities.push({...f,category,label});
    }

    // Parse named PAN-OS exports before applying positional syslog rules.
    const normalize=s=>s.trim().toLowerCase().replace(/[\s_.-]+/g,'');
    const deviceCols=new Set(['devicename','firewallname','firewallhostname','fwname']);
    const serialCols=new Set(['serialnumber','serial#','serial','deviceserialnumber','firewallserial','serialno']);
    const paused=new Set();
    function paIdentity(f,type,label){
      if(!f)return;
      const v=f.value.trim();
      if(!v||/^(?:-|n\/a|none|null|unknown)$/i.test(v))return;
      const i=f.start+f.value.indexOf(v);
      identity(field(v,i),type,label);
    }
    function named(row,header){
      for(const [i,t] of header.fields){
        const f=row[i];
        if(!f)continue;
        if(t==='firewall')paIdentity(f,t,'PAN-OS firewall name');
        if(t==='serial')paIdentity(f,t,'PAN-OS firewall serial');
        if(t==='user'||t==='host')paIdentity(f,t,'PAN-OS '+t);
      }
    }
    let header=null;
    if(/(?:device|firewall|fw)[ _.-]*(?:host[ _.-]*)?name|serial[ _.-]*(?:number|#|no)|\b(?:TRAFFIC|THREAT)\b/i.test(text)){
      for(const m of text.matchAll(/[^\r\n]+/g)){
        const line=m[0],offset=m.index;
        if(!line.includes(',')){header=null;continue}
        const row=cells(line.replace(/^\uFEFF/,'').replace(/[ \t]+$/,''),offset+Number(line.startsWith('\uFEFF')));
        if(!row.length){
          if(header)issues.push({start:offset,label:'Malformed firewall CSV row. Verify device name'});
          continue;
        }
        if(/(?:device|firewall|fw)[ _.-]*(?:host[ _.-]*)?name|serial[ _.-]*(?:number|#|no)/i.test(line)){
          const names=row.map(f=>normalize(f.value)),fields=new Map();
          const type=names.findIndex(n=>['type','logtype'].includes(n));
          const device=names.findIndex(n=>deviceCols.has(n)),serial=names.findIndex(n=>serialCols.has(n));
          if((device>=0||serial>=0)&&(type>=0||names.some(n=>['receivetime','generatedtime','sourceaddress','destinationaddress','timegenerated','threat/contenttype'].includes(n))||device>=0&&serial>=0)){
            names.forEach((n,i)=>{
              if(deviceCols.has(n))fields.set(i,'firewall');
              if(serialCols.has(n))fields.set(i,'serial');
              if(['sourcehostname','destinationhostname','srchostname','dsthostname'].includes(n))fields.set(i,'host');
              if(['sourceuser','destinationuser','srcuser','dstuser'].includes(n))fields.set(i,'user');
            });
            header={fields,type,device,size:row.length};
            protect(field(line,offset));paused.add(offset);continue;
          }
        }
        if(header&&(header.type<0||/^(?:traffic|threat|url|system|config|globalprotect|wildfire|data|userid|auth)$/i.test(row[header.type]?.value.trim()||''))){
          named(row,header);if(header.device<0)issues.push({start:offset,label:'No Device Name column recognized. Check firewall identity'});
          if(header.device>=row.length||row.length!==header.size)issues.push({start:offset,label:'Firewall CSV column count differs from header. Check device name'});
          if(header.type!==3||!when.test(row[1]?.value||'')||!when.test(row[6]?.value||'')||header.fields.get(2)!=='serial')paused.add(offset);
          continue;
        }
        if(header)header=null;
        if(!/^(?:TRAFFIC|THREAT)$/i.test(row[3]?.value||'')||!when.test(row[1]?.value||'')||!(when.test(row[6]?.value||'')||when.test(row[5]?.value||'')))continue;
        if(/^[a-z0-9][a-z0-9-]{6,31}$/i.test(row[2]?.value||''))paIdentity(row[2],'serial','PAN-OS serial');
        const sender=row[0].value.match(/(?:^|\s)([a-z0-9][a-z0-9_.-]{1,252})\s+(?:0|1)$/i);
        if(sender&&!/^\d+$/.test(sender[1])){
          const host=sender[1],a=row[0].start+sender.index+sender[0].indexOf(host);
          if(!/^\d+(?:\.\d+){3}$/.test(host))paIdentity(field(host,a),'firewall','PAN-OS syslog sender');
        }
        protect(row[3]);
        if(!when.test(row[6]?.value||'')){issues.push({start:offset,label:'Short PAN-OS layout. Verify remaining fields'});continue}
        const pos=row[3].value.toUpperCase()==='TRAFFIC'?52:59;
        if(row.length>pos){
          const standard=row.slice(pos-5,pos-1).every(f=>/^(?:\d+|-)?$/.test(f.value.trim()));
          if(standard)paIdentity(row[pos],'firewall','PAN-OS firewall name');
          else issues.push({start:offset,label:'Nonstandard PAN-OS layout. Verify firewall name or include CSV headers'});
        }else issues.push({start:offset,label:'PAN-OS row ends before Device Name. Check layout'});
      }
    }

    // Validate the default prefix independently of Device Name.
    // The tail may be truncated after the action (or the THREAT name).
    if (/,"?(?:TRAFFIC|THREAT)"?,|\bdev(?:name|id)=/i.test(text)) {
      for (const match of text.matchAll(/[^\r\n]+/g)) {
        const line = match[0], offset = match.index;if(paused.has(offset))continue;
        if (/,"?(?:TRAFFIC|THREAT)"?,/i.test(line)) {
          const row = cells(line,offset);
          const kind = row[3]?.value.toUpperCase();
          const threat = kind === 'THREAT';
          const ok = (threat || kind === 'TRAFFIC') && row.length >= (threat ? 33 : 31)
            && when.test(row[1].value) && when.test(row[6].value)
            && row.slice(7,11).every(f => ipSlot.test(f.value))
            && row.slice(24,28).every(f => /^\d{1,5}$/.test(f.value))
            && /^[a-z0-9_-]+$/i.test(row[29].value);
          if (!ok) {
            issues.push({start:offset,label:'Unrecognized PAN-OS column layout'});
            continue;
          }
          formats.add(threat ? 'PAN-OS Threat' : 'PAN-OS Traffic');
          paIdentity(row[2],'serial','PAN-OS firewall serial');
          identity(row[12],'user','source user (column 13)');
          identity(row[13],'user','destination user (column 14)');
          for (const i of [3,4,5,14,22,23,24,25,26,27,28,29,30]) {
            if (technical.test(row[i].value)) protect(row[i]);
          }
          if (threat) {
            if (/^dns(?:-base)?$/i.test(row[14].value) &&
                (/^[\w*-]+(?:\.[\w-]+)+\.?$/.test(row[31].value) || alias.test(row[31].value)) &&
                !ipSlot.test(row[31].value)) identity(row[31],'domain','DNS query');
            const id = /\((\d+)\)$/.exec(row[32].value);
            if (id) protect(field(id[1],row[32].end-id[1].length-1));
            if (id && /^[A-Za-z. -]+\(\d+\)$/.test(row[32].value) && !/@|\d+\.\d+/.test(row[32].value)) {
              protect(field(row[32].value.slice(0,id.index),row[32].start));
            }
          } else {
            if (/^[a-z -]{2,64}$/i.test(row[42]?.value || '')) protect(row[42]);
            for (const i of [31,32,33,34,36,39,40,44,45,46]) {
              if (row[i] && technical.test(row[i].value)) protect(row[i]);
            }
          }
        } else if (/\bdev(?:name|id)=/i.test(line) && /\b(?:logid|eventtime|srcip|dstip)=/i.test(line)) {
          formats.add('FortiGate');
          for (const kv of line.matchAll(/(?:^|\s)([\w.-]+)=("(?:[^"\\]|\\.)*"|[^\s"]+)/g)) {
            const key = kv[1].toLowerCase(), raw = kv[2];
            const at = offset+kv.index+kv[0].length-raw.length;
            protect(field(kv[1],at-1-kv[1].length));
            const val = raw.startsWith('"') ? field(raw.slice(1,-1),at+1) : field(raw,at);
            if (deviceKeys.has(key)) identity(val,'host',deviceKeys.get(key));
            else if (/^(?:user|srcuser|dstuser)$/.test(key)) identity(val,'user',key);
            else if (/^(?:src|dst)country$/.test(key) && /^[a-z -]{2,64}$/i.test(val.value)) protect(val);
            else if (fortMeta.test(key) && /^[\d:+-]+$/.test(val.value)) protect(val);
            else if (/^(?:action|type|subtype|service|trandisp|level)$/.test(key) && technical.test(val.value)) protect(val);
          }
        }
      }
    }

    // Scan JSON string tokens, including escaped quotes. Ignore key-like text
    // inside command lines. Numeric IDs and times must remain JSON numbers.
    if (/"(?:actor_process_[\w]+|detection_timestamp|causality_actor_process_[\w]+)"\s*:/.test(text)) {
      formats.add('Cortex XDR');
      const scalar = /\s*:\s*(?:"((?:[^"\\]|\\.)*)"|(-?\d+(?:\.\d+)?(?:[Ee][+-]?\d+)?))/y;
      for (const key of text.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
        const end = key.index+key[0].length;
        if (!/^\s*:/.test(text.slice(end,end+64))) continue;
        protect(field(key[1],key.index+1));
        scalar.lastIndex = end;
        const val = scalar.exec(text);
        if (!val) continue;
        const name = key[1], raw = val[1] ?? val[2];
        const f = field(raw,scalar.lastIndex-raw.length-(val[1] === undefined ? 0 : 1));
        if (/^(?:host_name|endpoint_name|agent_hostname)$/.test(name) && val[1] !== undefined) identity(f,'host',name);
        else if (/^(?:user_name|actor_effective_username|actor_process_username)$/.test(name) && val[1] !== undefined) identity(f,'user',name);
        else if (/^(?:alert_id|detection_timestamp|event_timestamp|event_id)$/.test(name) && /^\d+$/.test(raw)) protect(f);
        else if (/_image_sha256$/.test(name) && /^[a-f\d]{64}$/i.test(raw)) protect(f);
        else if (/_image_name$/.test(name) && /^[\w .-]+\.(?:exe|dll|sys|com|bat|ps1)$/i.test(raw)) protect(f);
      }
    }
    return {identities, protectedSpans, issues, formats:[...formats]};
  }
  return {scan};
})();
if (typeof module !== 'undefined') module.exports = SocFields;

