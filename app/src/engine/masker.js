const LogMasker = (() => {
  const ip = typeof module !== 'undefined' ? require('./core/ip.js') : AddressPolicy;
  const formats = typeof module !== 'undefined' ? require('./core/formats.js') : LogFormats;
  const soc = typeof module !== 'undefined' ? require('./core/soc.js') : SocFields;
  const ner = typeof module !== 'undefined' ? require('./core/ner.js') : typeof ContextNER === 'undefined' ? null : ContextNER;
  const customers = typeof module !== 'undefined' ? require('./core/customers.js') : CustomerNames;
  const extended = typeof module !== 'undefined' ? require('./core/identity.js') : IdentityRules;
  const rules = [
    ['SECRET', /(?:\bbearer|(?<![\w-])basic)[ \t]+([a-z0-9._~+\/=-]+)/gi],
    ['SECRET', /\b(?:authorization|x-api-key|api[_-]?key|password|passwd|secret|access[_-]?token|token)\b["']?[ \t]*[:=][ \t]*("(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|(?:bearer|basic)[ \t]+[^\s,;"}]+|[^\s,;"}']+)/gi],
    ['MAC', /\b(?:(?:[\da-f]{2}[:-]){5}[\da-f]{2}|(?:[\da-f]{4}\.){2}[\da-f]{4})\b/gi],
    ['IPV6', /(?:(?<![\w:])|(?<=\b(?:src|dst|ip|host|hostname|addr|address|source|destination|client|server):))(?=[\da-f]{0,4}:)(?:[\da-f:]|\.(?!\.)){2,45}(?![\w:])/gi],
    ['USER', /\b(?:user(?:name)?|account|actor|principal)\b["']?[ \t]*[:=][ \t]*("(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|\[?[^\s,;"}'\][]+)/gi],
    ['HOST', /\b(?:host(?:name)?|computer|device)\b["']?[ \t]*[:=][ \t]*("(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|[^\s,;"}']+)/gi],
    ['DOMAIN', /\b(?:https?|ldaps?|ftps?|sftp|ssh|scp|smb|nfs|rsync|git|svn|imaps?|smtps?|amqps?|mqtts?|redis|postgres(?:ql)?|mysql|mongodb|wss?|rtsp|tcp|udp):\/\/(?:[^\s/@]{1,256}@)?((?:[a-z0-9-]{1,63}\.)+[a-z]{2,63})\b/gi],
    ['DOMAIN', /\b(?:domain|dns|qname|fqdn)\b["']?[ \t]*[:=][ \t]*["']?([\w.-]+)/gi],
    ['ORG', /\b(?:org|company|organization|organisation)\b["']?[ \t]*[:=][ \t]*("(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|[^\s,;"}']+)/gi],
    ['PERSON', /\b(?:full_name|displayname|person)\b["']?[ \t]*[:=][ \t]*("(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|[^\s,;"}']+)/gi],
    ['EMAIL', /(?<![\w.%+-])[\w.%+-]+@[\w.-]+\.[a-z]{2,}\b/gi],
    ['IP', /(?<!\w|(?<!\.)\.)(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/g]
  ];

  const token = /\[[A-Z0-9]+_(?:IP)?\d{3,}\]/g;

  function scan(original, extra, policy) {
    // The rules read text, in which letters with a diacritic are plain letters.
    const source=LogFormats.flat(original),text=LogFormats.fold(source),escapes=LogFormats.escapes(original);
    const matches = [];
    // Packed messages that only their own decoded text may judge, as sorted ranges.
    let own=[];
    const foreign=m=>{
      if(!own.length||m.inner||m.type==='CUSTOM'||m.type==='CLIENT')return false;
      let l=0,h=own.length;while(l<h){const k=(l+h)>>1;if(own[k][1]<=m.start)l=k+1;else h=k}
      return l<own.length&&own[l][0]<m.end;
    };
    function record(match) {
      if(foreign(match))return;
      if (matches.length >= (policy.workspace ? 2000000 : 40000)) throw RangeError('Too many matches. Split the input.');
      if (match.type!=='CUSTOM' && match.type!=='CLIENT') {
        // A value never runs past the JSON string that holds it.
        const quote=escapes.quote(match.start,match.end);
        if(quote>=0){match.end=quote;while(match.end>match.start&&/\s/.test(source[match.end-1]))match.end--}
        if(match.start>=match.end)return;
        const v=source.slice(match.start,match.end);
        // A label of an earlier run stays as it is.
        if(/^\[?[A-Z\d]+_(?:IP)?\d{3,}\]?$/.test(v)&&(v[0]==='['||source[match.start-1]==='[')&&(v.endsWith(']')||source[match.end]===']'))return;
        if (extended.benign(v)) return;
        if (match.type==='DOMAIN' && DomainNames.shared(v)) return;
        if (match.hex && extended.inRange(source,match.start,match.end)) return;
        if (match.type!=='SECRET' && policy.keep?.(v)) return;
        if ((match.type==='USER'||match.type==='PERSON') && extended.genericUser(v)) return;
        // An unquoted object or array after a JSON key is structure, not a value.
        if (/^[[{]/.test(v) && /"\s*:\s*$/.test(source.slice(Math.max(0,match.start-8),match.start))) return;
        if (match.type==='SECRET' && /^authentication$/i.test(v)) return;
        if (/^NT$/i.test(v) && /^NT (?:AUTHORITY|SERVICE)\\/i.test(source.slice(match.start,match.start+13))) return;
        if (policy.secretValues?.has(v)) match={type:'SECRET',start:match.start,end:match.end};
      }
      matches.push(match);
    }
    function consider(type, start, end) {
      const field = text.slice(start, end);
      if (['USER','HOST','DOMAIN'].includes(type) && ip.parse(field)) return;
      if (type === 'USER' && /^[\w.%+-]+@[\w.-]+\.[a-z]{2,}$/i.test(field)) return;
      if (type === 'HOST') {
        // A kind of device is no name.
        if (/^(?:computer|mobile|tablet|phone|desktop|laptop|server|other|unknown|unmanaged|managed)$/i.test(field)) return;
        // A field name is only a hint. Preserve endpoint punctuation and ports.
        const endpoint = field.match(/^([^\s:/]+)(?::\d+)?(?:\/.*)?$/);
        if (endpoint) {
          if (ip.parse(endpoint[1])) return;
          end = start + endpoint[1].length;
        } else if (ip.parse(field.replace(/^\[/, '').split(/[\]%/]/)[0])) return;
      }
      if (type === 'IPV6' || type === 'IP') {
        const raw = field.replace(/\.$/, '');
        const address = ip.parse(raw);
        if (address) record({ ...address, start, end: start + raw.length });
        return;
      }
      record({ type, start, end });
    }
    customers.each(source,policy.catalog,record);
    const fieldBarriers=[],eventFields=[];
    SourceRules.each(text,policy.known,record,(a,b)=>fieldBarriers.push([a,b]),(a,b)=>eventFields.push([a,b]));
    if (policy.extended) extended.scan(text,policy.known,record);
    SecretRules.each(text,record);
    PersonalRules.each(text,record);
    // A credential found anywhere in the project is redacted at every other position.
    for (const value of policy.secretValues||[]) {
      if (value.length<6) continue;
      for (let at=source.indexOf(value);at>=0;at=source.indexOf(value,at+value.length))
        if (!/[\p{L}\d]/u.test(source[at-1]||'') && !/[\p{L}\d]/u.test(source[at+value.length]||'')) record({type:'SECRET',start:at,end:at+value.length});
    }
    // Explicit vendor fields take precedence over guesses from surrounding prose.
    for(const m of text.matchAll(/\b((?:tenant|company|customer|client|org(?:ani[sz]ation)?|klant)[ _-]?(?:name|naam|display[ _-]?name)|(?:firewall|fw|device|gateway)[ _-]?(?:name|hostname)|(?:device|firewall)[ _-]?serial(?:[ _-]?number)?)["']?[ \t]*[:=][ \t]*(?:"([^"\r\n]{2,96})"|'([^'\r\n]{2,96})'|([\p{L}\d][\p{L}\d_.-]{1,95}))/giu)){
      const val=m[2]||m[3]||m[4],start=m.index+m[0].length-val.length-(m[4]?0:1);
      // "deviceName" in JSON is an endpoint, "device_name" and "Device Name" a firewall.
      const type=/serial/i.test(m[1])?'SERIAL':/^device(?:Name|Hostname)$/.test(m[1])?'HOST':/^(?:firewall|device|fw|gateway)/i.test(m[1])?'FIREWALL':'ORG';
      if(!/^(?:unknown|null|none|true|false|n\/a|default)$/i.test(val)&&!ip.parse(val)&&/^[\p{L}\d][\p{L}\d &’'()._-]+$/u.test(val)&&!(type==='ORG'&&/^\d+$/.test(val)))
        record({type,start,end:start+val.length,field:m[1]});
    }
    if(/\b(?:device|firewall|gateway)[ _-]?(?:name|hostname)["']?\s*[:=]/i.test(source)){
      for(const m of source.matchAll(/\bserial(?:[ _-]?(?:number|no))?["']?[ \t]*[:=][ \t]*["']?([a-z0-9-]{8,30})(?=["',;}\s]|$)/gi)){
        const start=m.index+m[0].length-m[1].length;
        if(/\b(?:device|firewall|gateway)[ _-]?(?:name|hostname)["']?\s*[:=]/i.test(source.slice(Math.max(0,start-400),start).split(/[\r\n]/).pop()))
          record({type:'SERIAL',start,end:start+m[1].length,field:'Device serial'});
      }
    }
    // The number of a device or a ticket in a field with that name. A date with a counter is
    // the serial number of a DNS zone.
    const numbered=f=>{
      const k=f.key.toLowerCase().replace(/[\s_.-]/g,''),v=f.value.trim(),start=f.start+f.value.indexOf(v);
      if(/^(?:hardware|system|chassis|asset|unit|machine|bios|appliance)?(?:serial(?:number|no|nr|num)|serienummer|serienr)$/.test(k)&&/^[a-z\d][a-z\d-]{5,39}$/i.test(v)&&(v.match(/\d/g)||[]).length>3&&!zoneSerial(v))record({type:'SERIAL',start,end:start+v.length,field:'Serial number'});
      else if(policy.hybrid&&/^(?:number|nummer|nr|ticket|ticketnumber|ticketid|ticketnummer|incident|incidentnumber|change|changenumber|reference|ref|referentie|case|request)$/.test(k)&&ticketNumber.test(v))record({type:'INCIDENT',start,end:start+v.length,field:'Ticket number'});
    };
    Fields.each(text,numbered);Fields.table(text,numbered);
    if(policy.hybrid)for(const m of text.matchAll(/(?<![\w-])(?:INC|RITM|CHG|PRB|SCTASK|CTASK)\d{7,10}(?![\w-])/g))record({type:'INCIDENT',start:m.index,end:m.index+m[0].length,field:'Ticket number'});
    for(const m of text.matchAll(/\b(?:account|user|gebruiker)\s+([\w.%-]{2,64})(?=\s+(?:authenticated|logged (?:in|on|out)|signed in|failed to|heeft zich|is ingelogd)\b)/gi)){
      const start=m.index+m[0].length-m[1].length;
      if(!/^(?:name|status|login|account|user|authentication)$/i.test(m[1]))consider('USER',start,start+m[1].length);
    }
    const schema = soc.scan(text);
    const xdr=XDR.scan(text);
    for(const m of source.matchAll(/\b(?:password|passwd|api[_-]?key|client_secret|access_token|secret|token)\b[ \t]*[:=][ \t]*""([^"\r\n]+)""/gi)){
      const end=m.index+m[0].length-2;
      record({type:'SECRET',start:end-m[1].length,end});
    }
    for(const f of xdr.spans){
      const v=source.slice(f.start,f.end);
      if(!ip.parse(v))record(f);
    }
    for (const f of schema.identities) {
      if(['firewall','serial'].includes(f.category))record({type:f.category.toUpperCase(),start:f.start,end:f.end,field:f.label});
      else consider(f.category.toUpperCase(),f.start,f.end);
    }
    formats.csv(text,(t,a,b)=>{if(!xdr.inRow(a,b)||t==='SECRET')consider(t,a,b)});
    for(const m of source.matchAll(/(?<![\w.-])(?:desktop-[a-z0-9]{4,20}|laptop-[a-z0-9]{4,20}|kiosk[-_]?\d{1,6})(?![\w.-])/gi))
      if(!/(?:user(?:name)?|account|org|company|customer)["' \t]*[:=]["' \t]*$/i.test(source.slice(Math.max(0,m.index-40),m.index)))
        consider('HOST',m.index,m.index+m[0].length);
    if(policy.hybrid){
      for(const m of source.matchAll(/\b(zaaknummer|case[ _-]?(?:id|number)|ticket[ _-]?(?:id|number)|incident[ _-]?(?:id|number)|licen[cs]e|kenteken|dob|birthdate|geboortedatum)["' \t:=#]+([\w./-]*\d[\w./-]*)/gi)){
        const v=m[2].replace(/\.+$/,'');
        if(!v||ip.parse(v))continue;
        const start=m.index+m[0].length-m[2].length;
        consider(/dob|birth|geboorte/i.test(m[1])?'DATE':/licen|kenteken/i.test(m[1])?'LICENSE':'INCIDENT',start,start+v.length);
      }
    }
    for (const [type, pattern] of rules) {
      for (const hit of text.matchAll(pattern)) {
        const value = hit[1] ?? hit[0];
        const quoted = /^["']/.test(value);
        const trim = quoted ? 1 : 0;
        if (value.length <= 2 * trim) continue;
        const start = hit.index + hit[0].length - value.length + trim;
        let end = start + value.length - 2 * trim;
        consider(type, start, end);
      }
    }
    const info=IC.inspect(text);
    for(const f of eventFields)fieldBarriers.push(f);
    eventFields.sort((a,b)=>a[0]-b[0]);
    const inEventField=(a,b)=>{let l=0,h=eventFields.length;while(l<h){const m=(l+h)>>1;if(eventFields[m][1]<=a)l=m+1;else h=m}return l<eventFields.length&&eventFields[l][0]<b};
    // Standalone FQDNs can start with technical words like vpn or dns.
    for(const m of text.matchAll(/(?<![\w.@-])(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.){2,}[a-z]{2,63}(?![\w.-]|\.\w)/gi)){
      if(m[0].length>253||/\.(?:exe|dll|log|xml|json|txt|csv|bat|cmd|conf|yaml|js|py|ps1|zip|gz|html|sys|bin|ini|sh|pdf)$/i.test(m[0])||!DomainNames.real(m[0])||inEventField(m.index,m.index+m[0].length))continue;
      info.hits.push({type:'DOMAIN',start:m.index,end:m.index+m[0].length,key:'FQDN'});
    }
    // Messages in another notation, read as the original text by the rules and the models.
    // Planning and processing both take this path, so both see the same pieces.
    const inner=policy.depth>4?null:LogFormats.unpack(original),gaps=[],predicted=[],walls=LogFormats.walls(original);
    if(inner){
      const missed=[],deeper=[];
      own=inner.own;
      if(own.length)for(let i=matches.length-1;i>=0;i--)if(foreign(matches[i]))matches.splice(i,1);
      for(const s of scan(inner.text,[],{...policy,additional:null,coverage:null,templates:policy.templates||policy.coverage?.templates,gaps:missed,walls:deeper,depth:(policy.depth||0)+1,reportML:null})){
        const p=inner.place(s.start,s.end);if(!p)continue;
        // Predictions may not change the pieces that the outer text is divided into.
        if(s.detector==='ner')predicted.push({...s,start:p[0],end:p[1],inner:true});else record({...s,start:p[0],end:p[1],inner:true});
      }
      for(const [at,kind,state] of missed){const p=inner.place(at,at+1);if(p)gaps.push([p[0],kind,state])}
      gaps.sort((a,b)=>a[0]-b[0]);
      // The quotes and separators of a table inside a message are walls out here as well.
      for(const [a,b] of deeper){const p=inner.place(a,b);if(p)walls.push(p)}
      if(deeper.length)walls.sort((a,b)=>a[0]-b[0]);
    }
    if(policy.walls)for(const w of walls)policy.walls.push(w);
    // Keep existing secrets, IP addresses, aliases and parsed fields authoritative.
    const existing=matches.slice().sort((a,b)=>a.start-b.start);
    let ei=0;
    for(const h of info.hits.sort((a,b)=>a.start-b.start)){
      while(ei<existing.length&&existing[ei].end<=h.start)ei++;
      // A partial match inside a longer name must not leave the rest readable.
      const near=existing[ei];
      // sms.resend.low is the name of a queue or a metric, not of a domain.
      if(h.type==='DOMAIN'&&/^[a-z\d_.-]+$/.test(source.slice(h.start,h.end))&&Roles.term(source.slice(h.start,h.end))&&!DomainNames.real(source.slice(h.start,h.end)))continue;
      if(near?.start<h.end&&(near.type==='SECRET'||near.hex||near.start<=h.start&&near.end>=h.end||h.type!=='DOMAIN'))continue;
      const v=source.slice(h.start,h.end);
      // "user_agent" and "host_group" hold no user and no host.
      if(!ip.parse(v)&&!Roles.field(h.key)?.technical)record({...h,field:h.key});
    }
    for (const value of new Set(extra)) {
      if (!value.trim()) continue;
      let at = 0;
      while ((at = source.indexOf(value, at)) !== -1) {
        record({ type: 'CUSTOM', start: at, end: at + value.length });
        at += value.length;
      }
    }
    for(let i=matches.length-1;i>=0;i--){
      const m=matches[i];
      if(m.type==='SECRET'||m.type==='CUSTOM'||m.type==='CLIENT')continue;
      if(xdr.inHeader(m.start,m.end)||(['DOMAIN','IP','IPV6','GUID','INCIDENT','LICENSE'].includes(m.type)&&xdr.inTech(m.start,m.end)))matches.splice(i,1);
    }
    const index=matches.slice().sort((a,b)=>a.start-b.start),clues=[];
    CompanyClues.each(source,policy.companies,m=>{if(!xdr.inHeader(m.start,m.end))clues.push(m)});
    let clueIndex=0,clueEnd=-1;
    for(const c of clues.sort((a,b)=>a.start-b.start||b.end-a.end)){
      if(c.start<clueEnd)continue;
      while(clueIndex<index.length&&index[clueIndex].end<=c.start)clueIndex++;
      const h=index[clueIndex];
      if(h&&h.start<c.end){
        if(h.type==='ORG'&&h.start===c.start&&h.end===c.end){h.client=c.client;h.field=c.field}
        continue;
      }
      record(c);clueEnd=c.end;
    }
    // A partial custom selection must never expose the tail of a detected secret.
    matches.sort((a, b) => a.start - b.start || b.end - a.end);
    if (policy.hybrid && ner) {
      // Even excluded structured detections protect their boundaries from ML.
      // Suppress ML overlap with log syntax, including predictions starting mid-token.
      const barriers=info.protect.concat(xdr.headers,xdr.technical,xdr.barriers,fieldBarriers);
      // Names of XML elements and attributes.
      if(/<\/?[A-Za-z]/.test(source))for(const m of source.matchAll(/<\/?[A-Za-z][\w:.-]*|(?<=<[^<>]{0,200}\s)[A-Za-z_][\w:.-]*(?==["'])/g))barriers.push([m.index,m.index+m[0].length]);
      for(const m of source.matchAll(/\bNT (?:AUTHORITY|SERVICE)\\+(?:SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|\w+)|\b(?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\b(?:\\+(?:Software|System)\b)?(?:\\+(?:Microsoft|Policies|Wow6432Node|CurrentControlSet|Windows(?: NT)?|CurrentVersion|Run(?:Once)?|Services)\b)*/gi))barriers.push([m.index,m.index+m[0].length]);
      for(const row of source.matchAll(/^[^\r\n]{1,2048}$/gm)){
        const names=row[0].split(',').map(x=>x.trim().replace(/^"|"$/g,''));
        if(names.length>=3&&names.every(x=>/^(?:timestamp|user name|initiated by|pid|tid|behaviou?r description|action type|description|initiator (?:path|cmd|sha256)|behaviou?r id|integrity level|cgo type|impersonated|injected code execution|user present|rpc (?:uuid|opnum)|device name|source address|destination address|receive time|action)$/i.test(x)))
          barriers.push([row.index,row.index+row[0].length]);
      }
      const dateKey=/(?:birth(?:day|date)?|dob|geboortedatum|born)[\s"':=]{0,15}$/i;
      for(const rule of [
        /(?<!\d)(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4})(?:[T ]\d{1,2}:\d\d(?::\d\d)?(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)?(?!\d)/gi,
        /(?<![\d:])(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?(?:[.,]\d+)?(?:[ ]?(?:AM|PM|Z)|[+-]\d{2}:?\d{2})?(?![\d:])/gi,
        /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ \t]+\d{1,2}(?=[ \t]+\d{1,2}:\d{2})/gi,
        /\b(?:(?:source|destination|src|dst|client|remote|local|target|device)[ _-]+)?(?:mac(?:[ _-]+address)?|ip(?:v[46])?(?:[ _-]+address)?|vlan(?:[ _-]+id)?|port|hostname|host[ _-]+name|user[ _-]+name|rssi|signal(?:[ _-]+strength)?|channel|timestamp|ssid|protocol|interface|bytes|packets|latency|duration)(?:[ \t:=#-]+\d+(?:\.\d+)?(?![\d.]))?\b/gi,
        /(?<![\w.])[+-]?\d+(?:\.\d+)?[ \t]*(?:dBm?|ms|GHz|MHz|Mbps|Kbps|Gbps)\b/gi,
        /\b(?:time|date|event|status|action|allow|deny|drop|tcp|udp|icmp|dns|dhcp|http|https|tls|ssl|vpn|wifi|ethernet|connected|disconnected|success|failed|unknown)\b/gi
      ]){
        for(const m of source.matchAll(rule)){
          if(dateKey.test(source.slice(Math.max(0,m.index-40),m.index)))continue;
          barriers.push([m.index,m.index+m[0].length]);
        }
      }
      barriers.sort((a,b)=>a[0]-b[0]);
      let bi=0;
      const machinePlace=new RegExp('(?:^|[^\\w-])(?:'+Roles.machineCue+'|'+Roles.accessCue+'|[Oo]n|[Oo]p|[Ff]rom|[Vv]an|[Vv]anaf|[Tt]o|[Nn]aar|[Vv]ia|[Aa]t)[ ]?[:(]?[ ]?["\'(]?$'),accountPlace=new RegExp('(?:^|[^\\w-])(?:'+Roles.accountCue+'|'+Roles.actorCue+'|by|door|as|als|voor|for)[ ]?[:(]?[ ]?["\'(]?$');
      function placeOf(before){
        const key=/([A-Za-z][\w.-]{1,40})["']?\s*[:=]\s*["']?$/.exec(before);
        if(key){const r=Roles.field(key[1]);return !!r?.type}
        return machinePlace.test(before)||accountPlace.test(before);
      }
      function acceptML(c){
        while(bi<barriers.length&&barriers[bi][1]<=c.start)bi++;
        if(barriers[bi]?.[0]<c.end)return false;
        const v=source.slice(c.start,c.end),before=source.slice(Math.max(0,c.start-64),c.start),after=source.slice(c.end,c.end+32);
        if(/\bC\s*=\s*$/i.test(before)&&/^[A-Z]{2}$/.test(v))return false;
        if(/^\W*(?:an? )?(?:kerberos|ntlm|saml|oauth|ldap|tgt|tgs|root|forwardto|param\w*)\W*$/i.test(v))return false;
        if(/^(?:pan-os|logon type|authentication|noerror|nxdomain|servfail|refused|rpc|vsys\d+|powershell|windowspowershell|pwsh|cmd|mandatory|integrity level|(?:low|medium|high|system) mandatory level|local rpc|process start|process end|amsi event)$/i.test(v)||/\b(?:mandatory level|process start|process termination|source vlan|source mac)\b/i.test(v))return false;
        if(c.type==='DATE'&&!dateKey.test(before))return false;
        // Models read log vocabulary as names. Ordinary words need stronger evidence.
        if(['PERSON','ORG','LOCATION','IDENTIFIER','INCIDENT','USER','HOST'].includes(c.type)){
          const words=v.match(/[\p{L}\p{N}]+(?:['’][\p{L}]+)?/gu)||[];
          if(!words.length||v.trim().length<2||/^[a-z]{1,2}$/.test(v)||/^[A-Z]{2}$/.test(v)||/^X-/.test(v))return false;
          // A program with its process number: dhcpd[2809].
          if(/^\[\d+\]/.test(after)&&/(?:^|\s)$/.test(before))return false;
          // A rule, job, release or interface keeps its name, whatever a model says.
          const one=/^[\w.-]+$/.test(v)&&/[\d_.-]/.test(v);
          if(Products.known(v)||one&&(Roles.port(v)||(placeOf(before)?Roles.fixed(v):Roles.object(v)||Roles.labelled(before,after))))return false;
          // A compound with a word that only a log uses: DiskReadTotal, Afdruk-Profiel. And the
          // groups that every Windows domain has.
          if(!/^(?:WIN|DESKTOP|LAPTOP|PC|WS|SRV)-/i.test(v)&&['PERSON','ORG','LOCATION','IDENTIFIER'].includes(c.type)&&!placeOf(before)&&(/^\p{Lu}[\p{L}-]+$/u.test(v)&&/\p{L}-\p{L}|\p{Ll}\p{Lu}|\p{Lu}{2}\p{Ll}/u.test(v)&&(v.split(/-|(?<=\p{Ll})(?=\p{Lu})|(?<=\p{Lu})(?=\p{Lu}\p{Ll})/u).some(p=>Roles.technical(p.toLowerCase()))||Roles.strong(v.split(/-|(?<=\p{Ll})(?=\p{Lu})/u).at(-1).toLowerCase())||v.includes('-')&&Roles.strong(v.split('-')[0].toLowerCase()))||Terms.strong(v.toLowerCase())&&!Lexicon.name(v)||/^(?:(?:Print|Backup|Account|Server) )?Operators$|^(?:Domain|Enterprise|Schema) Admins$|^Remote Desktop Users$/.test(v)))return false;
          // Wissen-Na-30-Dagen, Zone-Check-Noord: a title of ordinary words. The parts of a double name
          // are names themselves. The same goes for words in lower case: cold-start-us.
          if(['PERSON','ORG','LOCATION','IDENTIFIER'].includes(c.type)&&!placeOf(before)&&/^\p{L}[\p{L}\d]*(?:[-_]\p{L}?[\p{L}\d]+)+$/u.test(v)&&!/^(?:WIN|DESKTOP|LAPTOP)-/.test(v)){
            const parts=v.split(/[-_]/).filter(p=>/\p{L}{3}/u.test(p)),named=p=>Lexicon.name(p)||Surnames.has(p.toLowerCase());
            if(parts.length&&!parts.some(named)&&(/^\p{Lu}/u.test(v)?parts.some(p=>Lexicon.known(p)||Roles.strong(p.toLowerCase())||Roles.weak(p.toLowerCase())):parts.every(p=>Lexicon.known(p)||Roles.strong(p)||Roles.weak(p)||!!Roles.seam(p))&&!Roles.odd(v)&&!parts.some(p=>NameThemes.has(p))))return false;
          }
          // RetourVenster30, TimeTabler: words of the vocabulary written together. And a word in lower
          // case is no place, and only a person when it is a name.
          if(!placeOf(before)&&/^[\p{L}\d._-]+$/u.test(v)&&['PERSON','ORG','LOCATION','IDENTIFIER','INCIDENT'].includes(c.type)){
            const parts=v.split(/[-_.]|(?<=\p{Ll})(?=\p{Lu})|(?<=\p{L})(?=\d)/u).filter(p=>/\p{L}{3}/u.test(p)),named=p=>Lexicon.name(p)||GivenNames.has(p.toLowerCase())||Surnames.has(p.toLowerCase());
            if(/^\p{Lu}\p{Ll}+\p{Lu}/u.test(v)&&parts.length>1&&!parts.some(named)&&parts.filter(p=>Lexicon.known(p)||Terms.strong(p.toLowerCase())).length>=parts.length/2&&!parts.some(p=>NameThemes.has(p.toLowerCase())))return false;
            if(c.type==='INCIDENT'&&(/[a-z]{4}/.test(v)||(v.match(/\d/g)||[]).length<4)||c.type==='IDENTIFIER'&&/^[A-Z]{2,5}-\d$/.test(v)||Roles.file(v)||Products.known(v)&&!/\s/.test(v))return false;
            // co2.dose, weiger-gastnetwerk, UITDIENST, Snapshot-Rotate: without the form of a name.
            if(/^[a-z\d]+(?:[-_.][a-z\d]+)+$/.test(v)&&!Slots.kind(v)&&!parts.some(p=>named(p)||NameThemes.has(p)))return false;
            if(/^[A-Z]{6,}$/.test(v)&&/(?:DIENST|HEID|GRAAD|ING|ATIE|TION|MENT|TEIT|SCHAP|NACHT|TIJD|STAND|SOM)$/.test(v))return false;
            if(['PERSON','LOCATION'].includes(c.type)&&/^\p{Lu}\p{Ll}+(?:-\p{Lu}[\p{Ll}\d]+)+$/u.test(v)&&!parts.some(named)&&!parts.some(p=>NameThemes.has(p.toLowerCase())))return false;
            if(['PERSON','LOCATION'].includes(c.type)&&/^[a-z]{4,}$/.test(v)&&!parts.some(named)&&!Slots.kind(v)&&!(c.type==='PERSON'&&accountPlace.test(before)))return false;
          }
          // Venturi-buis, Kalman filter, Merkle tree: a method or an instrument with the name of its inventor.
          if(['PERSON','ORG','LOCATION','IDENTIFIER','HOST'].includes(c.type)&&!placeOf(before)&&Terms.invention(v,after))return false;
          // Capitals and field names in a log are words of the log.
          if(['PERSON','ORG','LOCATION'].includes(c.type)&&words.length===1&&(/^[A-Z]{4,}$/.test(v)&&(Lexicon.certain(v)||/VPN|SSL|LDAP|SAML|DHCP|HTTP/.test(v))||/^(?:CET|CEST|UTC|GMT|EST|PST|MET)$/.test(v)||Roles.field(v)&&!placeOf(before)))return false;
          if(words.every(w=>w.length===1||/^\d+$/.test(w)||Lexicon.strict(w))){
            // Ordinary words need a place that asks for a machine or an account, and the form of a name.
            const place=['HOST','USER'].includes(c.type)&&one&&Roles.nameLike(v)&&placeOf(before);
            if(!place)return false;
          }
          if(/^[A-Z]{4,}$/.test(v)&&Roles.theme(v))c.type='HOST';
          if(['PERSON','LOCATION'].includes(c.type)&&/^[A-Z]{4,}$/.test(v))return false;
          // "Rol gewijzigd" is a label with a verb. Names have capitals and particles.
          if(['PERSON','ORG','LOCATION'].includes(c.type)&&/^\p{Lu}/u.test(v)&&/ \p{Ll}[\p{L}]*$/u.test(v)&&!/ (?:van|de|der|den|en|and|of|the|bv|nv)$/.test(v))return false;
          if(words.length===1&&(/^(?:af|toe|op|aan|uit|in|over|door|bij|mee|na|om|voor|weg|terug)ge\w+(?:d|t|en|aan)$/i.test(v)||['PERSON','ORG','LOCATION'].includes(c.type)&&!/\p{Lu}|[\d._]/u.test(v)&&Lexicon.known(v)&&!Lexicon.name(v)&&!placeOf(before)||c.type==='LOCATION'&&/\w{4}(?:ed|lijk|ly)$/.test(v)||c.type==='IDENTIFIER'&&/^[A-Z]{4,}$/.test(v)&&Lexicon.known(v)))return false;
          // A model has no type for an account and calls it a person.
          if(c.type==='USER'&&!placeOf(before)&&/^[a-z\d]+(?:[-_.][a-z\d]+)+$/.test(v)&&!Slots.kind(v)&&!Slots.service(v)&&!/@/.test(v))return false;
          if(c.type==='PERSON'&&/^[a-z][a-z\d._-]{3,}$/.test(v)&&(/[\d._-]/.test(v)||accountPlace.test(before)))c.type='USER';
          if(['PERSON','ORG','LOCATION'].includes(c.type)&&(words.length===1&&Lexicon.compound(v)||words.every(w=>Lexicon.certain(w)||Products.certain(w))))return false;
          const opening=!before.trim()||/(?:^|[.!?:\r\n\]])\s*$/.test(before);
          if(words.length===1&&opening&&c.engine==='v10'&&Lexicon.known(words[0]))return false;
          if(['INCIDENT','IDENTIFIER'].includes(c.type)&&!/\d/.test(v)&&(c.type==='INCIDENT'||words.every(w=>Lexicon.known(w))))return false;
        }
        if(c.type==='DOMAIN'&&/^[a-z\d_.-]+$/.test(v)&&Roles.term(v)&&!DomainNames.real(v))return false;
        if(c.type==='MONEY'&&!/(?:\p{Sc}|\b(?:EUR|USD|GBP|CAD|CHF|AUD|JPY)\b)/iu.test(v)&&!/(?:amount|price|totaal|total|bedrag|cost)[\s"':=]*$/i.test(before))return false;
        if(c.type==='LICENSE'&&!/(?:licen[cs]e|registration|kenteken|plate|zaaknummer|case[ _-]?(?:id|number))[\s"':=#]*$/i.test(before)&&!(/^(?=.*[A-Z])(?=.*\d)(?:[A-Z]{1,3}|\d{1,3})-(?:[A-Z]{2,3}|\d{2,3})-(?:[A-Z]{1,2}|\d{1,2})$/.test(v)&&v.length===8&&!Roles.object(v)))return false;
        if(!/[\p{L}\d]/u.test(v))return false;
        if(!/\p{L}/u.test(v)&&!['DATE','MONEY','LICENSE'].includes(c.type)&&!/(?:user|account|client|customer|incident|case|ticket|id)[\s"':=#]*$/i.test(before))return false;
        // Part of a word or of a compound name.
        if(/[\p{L}\d]$/u.test(before)&&/^[-_./:][\p{L}\d]/u.test(v))return false;
        if(/[\p{L}\d_]$/u.test(before)&&/^[\p{L}\d_]/u.test(v)||/[\p{L}\d_]$/u.test(v)&&/^[\p{L}\d_]/u.test(after))return false;
        if(/^(?:source|destination|client|device|address|signal|time|host|log|event|user|name|date|id|dBm|network|server|router|switch|kernel|timestamp|message)$/i.test(v.trim()))return false;
        if(c.type==='ORG'&&/^[\w.-]+$/.test(v)&&!/(?:company|org|organization|klant|customer)[\s"':=]*$/i.test(before)&&(/^\s*[|\t,;]/.test(after)||/[|\t,;]\s*$/.test(before)))c.type='IDENTIFIER';
        return true;
      }
      const fixed = matches.slice();
      let cursor = 0;
      // Both models decode independent lines. Keep absolute offsets for review and restore.
      const context=[],neural=[],cache=policy.mlCache||new Map();
      let nextUpdate=0;
      let fi=0,gi=0;
      const outside=[],covered=Shortened.of(inner?.ranges);
      const coverage=policy.coverage,templates=policy.templates||coverage?.templates;
      for(const row of Lines.all(source)){
        // Messages that were read on their own leave a mark, the models read the rest.
        const {line,back,into}=covered.line(row[0],row.index),from=0,start=row.index,to=start+row[0].length,pairs=[];
        while(fi<fixed.length&&fixed[fi].end<=start)fi++;
        for(let k=fi;k<fixed.length&&fixed[k].start<to;k++){
          const p=into(Math.max(start,fixed[k].start),Math.min(to,fixed[k].end)),last=pairs.at(-1);
          if(!p)continue;
          if(last&&last[1]>=p[0])last[1]=Math.max(last[1],p[1]);else pairs.push(p);
        }
        // A line counts as read only when every piece of it was read.
        let embedded='read',external='read',pi=0;
        while(gi<gaps.length&&gaps[gi][0]<to){const [,kind,state]=gaps[gi++];if(kind==='embedded')embedded=state;else if(external==='read')external=state}
        for(const seg of Segments.of(line)){
          const piece=line.slice(seg.start,seg.end),base=from+seg.start,inside=[];
          while(pi<pairs.length&&pairs[pi][1]<=seg.start)pi++;
          for(let k=pi;k<pairs.length&&pairs[k][0]<seg.end;k++)inside.push([Math.max(0,pairs[k][0]-seg.start),Math.min(piece.length,pairs[k][1]-seg.start)]);
          const shape=Templates.of(piece,inside),words=/\p{L}{2}/u.test(shape.key);
          templates?.add(shape.key);
          // Planning pass: collect one example per template for the external model.
          if(policy.plan){
            const known=policy.plan.get(shape.key);
            if(known)known.n++;else if(words)policy.plan.set(shape.key,{line:piece,slots:shape.slots,n:1});
            continue;
          }
          if(!words)continue;
          const mine=c=>c.start+seg.start>=seg.from&&c.start+seg.start<seg.to;
          let found=cache.get(shape.key);
          if(!found){
            found={slots:shape.slots,hits:[[],[]],failed:false};
            try{found.hits=[ner.detect(piece).filter(c=>c.score>=(policy.threshold??.45)),V10.detect(piece)]}
            catch{found.failed=true}
            if(cache.size<50000)cache.set(shape.key,found);
          }
          if(found.failed)embedded='failed';
          for(let i=0;i<2;i++)for(const c of Templates.project(found.hits[i],found.slots,shape.slots))
            if(mine(c)){const p=back(c.start+base,c.end+base);if(p)(i?neural:context).push({...c,start:p[0],end:p[1]})}
          // The same text gives the same answer, also when its template changed.
          const extra=policy.answers?.get(shape.key)||Templates.literal(policy.answers,piece,shape.slots);
          if(extra)for(const c of Templates.project(extra.hits,extra.slots,shape.slots)){const p=mine(c)&&back(c.start+base,c.end+base);if(p)outside.push({...c,start:p[0],end:p[1]})}
          else if(external==='read')external=policy.unanswered?.get(shape.key)||'skipped';
        }
        if(policy.gaps&&!policy.plan){if(embedded!=='read')policy.gaps.push([start,'embedded',embedded]);if(external!=='read')policy.gaps.push([start,'model',external])}
        if(coverage&&!policy.plan&&row[0].trim()){coverage.lines++;coverage.embedded[embedded]++;coverage.model[external]++}
        if(start>=nextUpdate){policy.reportML?.(start/source.length);nextUpdate=start+Math.max(8192,source.length/100)}
      }
      // Messages that were read on their own have their predictions already.
      const external=(policy.additional||[]).concat(outside).filter(c=>{
        const v=source.slice(c.start,c.end);
        if(!['PERSON','LOCATION','ORG'].includes(c.type)||v.length<2||v.length>110)return false;
        // A model without a type for machines calls basalt-09 a person or a place.
        if(/^[a-z]{4,14}-\d{2,3}$/.test(v)&&!Lexicon.certain(v.slice(0,v.indexOf('-')))&&!Roles.object(v)&&!Roles.port(v)&&!Roles.thing(v.slice(0,v.indexOf('-')))&&!Roles.labelled(source.slice(Math.max(0,c.start-48),c.start),source.slice(c.end,c.end+24))){c.type='HOST';return true}
        if(!/^[\p{L}][\p{L}\p{M} .&’'-]*[\p{L}.]$/u.test(v))return false;
        if(/^(?:microsoft(?: corporation)?|powershell|windows|local rpc|medium mandatory level|process start|source mac|source vlan|vlan|dns|tcp|udp|ssh|vpn|amsi|system|file|program files|allow|deny|trust|untrust|success|unknown)$/i.test(v))return false;
        if(/[\\/.$_]/.test(source[c.start-1]||'')||/^[\\/_=:]|^\.[a-z]/i.test(source.slice(c.end,c.end+2)))return false;
        return true;
      });
      const all=[...context,...neural,...external].sort((a,b)=>a.start-b.start||b.end-a.end||b.score-a.score);
      const ready=[];for (const candidate of all) {
        if(['ORG','PERSON','LOCATION'].includes(candidate.type)){
          const prefix=source.slice(candidate.start,candidate.end).match(/^(?:klant|customer|organisatie|company)\s+(?=[A-Z])/uim);
          if(prefix&&prefix.index===0)candidate.start+=prefix[0].length;
          // Ordinary words in front of a name: "Bij Vlierzoom Groep", "Status Mila Bos". Words
          // that also start a name, such as Van and De, stay.
          for(let m;m=/^(\p{Lu}[\p{L}-]*)[ ]+((?:van|voor|namens|bij|met|aan|from|for|by|at|with|to)[ ]+)?(?=\p{Lu}[\p{L}'’.-]*(?:[ ]|$))/u.exec(source.slice(candidate.start,candidate.end));){
            if(/^(?:De|Den|Der|Van|Het|Ter|Ten|Te|El|Al|La|Le|Di|Da|Von|St|The|Sint|Mei|Jan|April|May|June|August|Yara|Mark|Will|Grant|Rose|Art|Guy|Max|Dawn|Faith|Grace|Hope|Joy|Bill|Pat|Drew|Chase)$/.test(m[1])||Lexicon.name(m[1])||!Lexicon.certain(m[1])&&!(m[2]&&(Lexicon.compound(m[1])||/(?:verzoek|melding|aanvraag|gesprek|bericht|notitie|opdracht|afspraak|klacht|vraag|reactie|request|report)$/.test(m[1]))))break;
            // "Management Consultants" has nothing but ordinary words.
            if(source.slice(candidate.start+m[0].length,candidate.end).split(/[ ]+/).every(w=>Lexicon.certain(w)))break;
            candidate.start+=m[0].length;
          }
          // "Report by Jane Doe": the lead-in explains the event and is not part of the name.
          const lead=/^(?:Melding|Ticket|Verzoek|Vraag|Bericht|Mail|E-mail|Telefoontje|Aanvraag|Report|Message|Call|Request|Email|Notitie|Reactie|Klacht|Terugbellen|Gesproken|Dossier)[ ]+(?:van|door|met|namens|from|by|with|for)[ ]+(?=\p{Lu})/u.exec(source.slice(candidate.start,candidate.end));
          if(lead)candidate.start+=lead[0].length;
          if(/^van (?:Stichting|Vereniging|Gemeente|Bedrijf)\b/u.test(source.slice(candidate.start,candidate.end)))candidate.start+=4;
        }
        while (cursor<fixed.length && fixed[cursor].end<=candidate.start) cursor++;
        if (cursor<fixed.length && fixed[cursor].start<candidate.end) continue;
        if (!acceptML(candidate)||policy.rejected?.has(candidate.start)) continue;
        // Between a preposition and a name only words with a capital: they start the name.
        if(['ORG','PERSON'].includes(candidate.type)){
          const lead=/(?:^|[^\p{L}])(?:voor|van|bij|namens|door|met|aan|for|from|at|by|with|of|to)[ ]((?:\p{Lu}\p{Ll}[\p{L}'\u2019-]*[ ]){1,3})$/u.exec(source.slice(Math.max(0,candidate.start-64),candidate.start));
          if(lead&&/^\p{Lu}/u.test(source[candidate.start])&&!lead[1].trim().split(' ').some(w=>Roles.field(w)?.type||Products.certain(w))&&!(fixed[cursor-1]?.end>candidate.start-lead[1].length))candidate.start-=lead[1].length;
        }
        if (candidate.score >= (policy.threshold ?? 0.45)) ready.push(candidate);
      }
      for(const c of IC.combine(source,ready,info))record(c);
      for(const c of predicted)record(c);
      matches.sort((a,b)=>a.start-b.start);
    }
    else if (policy.coverage) for (const row of Lines.all(source)) if (row[0].trim()) policy.coverage.lines++;
    // The legal form belongs to the name in front of it: "[ORG] b.v.".
    for(const m of matches)if(m.type==='ORG'){const form=/^(?:[ ]\p{Lu}[\p{L}'\u2019&-]+){0,3},?[ ](?:[bBnN]\.[vV]\.|[BN]V|Inc\.?|Ltd\.?|LLC|LLP|PLC|GmbH|S\.A\.|SARL|U\.A\.|AG|AB|Oyj?|Sp\. z o\.o\.|(?:& |en )(?:Zn\.|Zonen|Zoon|Co\.?|Sons))(?![\p{L}\d])/u.exec(source.slice(m.end,m.end+64));if(form)m.end+=form[0].length}
    if(policy.hybrid)complete(source,matches);
    // Places in a sentence or a record that can only hold an account or a machine.
    for(const f of Slots.find(text,solid(matches)))if(f.sure&&!inEventField(f.start,f.end))record({type:f.type,start:f.start,end:f.end,field:'Place in the line'});
    matches.sort((a,b)=>a.start-b.start||b.end-a.end);
    // The name of a column is no value. A credential or a term of the reviewer stays masked.
    // Also when the table is packed in JSON or in a cell of another table.
    const heads=[...Fields.heads(text),...Fields.headsWithin(original)].sort((x,y)=>x[0]-y[0]||x[1]-y[1]);
    if(heads.length){let h=0;for(let i=0;i<matches.length;i++){const m=matches[i];while(h<heads.length&&heads[h][1]<=m.start)h++;if(h<heads.length&&heads[h][0]<m.end&&!['SECRET','CUSTOM','CLIENT'].includes(m.type)&&(m.start>=heads[h][0]||m.end<=heads[h][1]))m.drop=true}}
    const spans = [];
    // An address that stays readable on purpose stays whole. No other rule masks a part of it.
    const open = [];
    if (policy.keep || ['PRIVATE','PUBLIC','SPECIAL'].some(k=>policy[k]===false)) ip.each(source,(start,end,scope,value)=>{if(policy[scope]===false||policy.keep?.(value))open.push([start,end])});
    let shown = 0;
    const protectedFields = schema.protectedSpans.sort((a,b) => a.start-b.start);
    let at = 0;
    let addressEnd = -1;
    for (const match of matches) {
      if (match.drop) continue;
      while (at < protectedFields.length && protectedFields[at].end <= match.start) at++;
      const evidence = protectedFields[at];
      if (evidence && evidence.start < match.end && match.type !== 'SECRET' && !match.hex) continue;
      while (shown < open.length && open[shown][1] <= match.start) shown++;
      if (shown < open.length && open[shown][0] <= match.start && match.end <= open[shown][1] && !['SECRET','CUSTOM','CLIENT'].includes(match.type)) continue;
      // A MAC-like fragment inside an IPv6 literal must respect IP policy.
      if (match.type === 'MAC' && match.end <= addressEnd) continue;
      if (match.hex) addressEnd = Math.max(addressEnd, match.end);
      if (policy[match.scope || match.type] === false) continue;
      const previous = spans.at(-1);
      if (previous && match.start < previous.end) {
        if (match.end > previous.end) delete previous.hex;
        previous.end = Math.max(previous.end, match.end);
        if (match.type === 'SECRET') previous.type = 'SECRET';
        else if(previous.type!=='SECRET'&&!previous.sure&&['FIREWALL','SERIAL'].includes(match.type)&&previous.start===match.start&&previous.end===match.end&&!previous.hex){previous.type=match.type;previous.field=match.field}
      } else spans.push(match);
    }
    let end=0;
    return apart(spans,walls,original).filter(s=>{
      if(source!==original){while(s.start<s.end&&/\s/.test(source[s.start]))s.start++;while(s.end>s.start&&/\s/.test(source[s.end-1]))s.end--}
      // The sign behind a name is no part of it: C:\\Users\\mbos> dir, (mbos).
      if(['USER','HOST','FIREWALL','DOMAIN'].includes(s.type)&&!s.hex)while(s.end-s.start>1&&/[>)\]},;]/.test(original[s.end-1])&&!/[<([{]/.test(original.slice(s.start,s.end)))s.end--;
      // svc_printrun$: the sign belongs to the name of a machine or a service account.
      if(s.type==='USER'&&original[s.end]==='$'&&!/[\w({$]/.test(original[s.end+1]||''))s.end++;
      const ok=escapes.fit(s);s.start=Math.max(s.start,end);if(!ok||s.start>=s.end)return false;
      // What is left of a value may be nothing but quotes and brackets.
      if(s.type!=='SECRET'&&s.type!=='CUSTOM'&&!s.hex&&!/[\p{L}\d]/u.test(original.slice(s.start,s.end)))return false;
      end=s.end;return true});
  }

  // INC0012345: the form in which service desks number their tickets.
  const ticketNumber=/^(?:INC|RITM|REQ|CHG|PRB|SCTASK|CTASK|TASK|CASE)[-_]?\d{5,12}$/;
  const zoneSerial=v=>/^(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{0,2}$/.test(v);

  // The found values without overlap, in their order.
  function solid(matches) {
    const out=[];
    for(const m of matches){const last=out.at(-1);if(last&&m.start<last.end){if(m.end>last.end)last.end=m.end}else out.push({start:m.start,end:m.end,type:m.type})}
    return out;
  }

  // Cuts a value at the borders of the cells of a table. Each cell keeps its own part.
  function apart(spans,walls,text) {
    if(!walls.length)return spans;
    const out=[];let w=0;
    for(const s of spans){
      while(w<walls.length&&walls[w][1]<=s.start)w++;
      if(w>=walls.length||walls[w][0]>=s.end){out.push(s);continue}
      let at=s.start;
      const part=(a,b)=>{
        while(a<b&&/\s/.test(text[a]))a++;while(b>a&&/\s/.test(text[b-1]))b--;
        if(b>a){const p={...s,start:a,end:b};if(p.hex)delete p.hex;out.push(p)}
      };
      for(let k=w;k<walls.length&&walls[k][0]<s.end;k++){part(at,walls[k][0]);at=Math.max(at,walls[k][1])}
      part(at,s.end);
    }
    return out;
  }

  // A cell that holds nothing but one name belongs to that name as a whole. Models and
  // rules often find a part of it: "Vlier [ORG]", "[PERSON] ter Horst".
  const cell=/^\p{Lu}[\p{L}'\u2019&.-]*(?:[ ](?:\p{Lu}[\p{L}'\u2019&.-]*|&|en|and|of|van|de|der|den|het|ter|ten|te|op|von|du|da|di|del|la|le|'t|'s)){1,5}$/u;
  function complete(source,matches) {
    const kinds=new Set(['PERSON','ORG','LOCATION']),order=matches.slice().sort((a,b)=>a.start-b.start);
    for(const m of matches){
      if(!kinds.has(m.type)||m.client)continue;
      const left=source.slice(Math.max(0,m.start-48),m.start),right=source.slice(m.end,m.end+48);
      const a=/(?:^|[;|\t\r\n\u2028"<>=]|[>:|] |\\")([^;|\t\r\n\u2028"<>=:]*)$/.exec(left),b=/^([^;|\t\r\n\u2028"<>=:(\\]*?)(?=\s*(?:[;|\t\r\n\u2028"<>\\]|\s\(|$))/.exec(right);
      if(!a||!b||!a[1]&&!b[1]||left.length===48&&a.index===0)continue;
      let start=m.start-a[1].trimStart().length;const end=m.end+b[1].length;
      // "Contract Mila Bos": the kind of document is no part of the name.
      for(let w;start<m.start&&(w=/^(\S+)\s+/.exec(source.slice(start,m.start)))&&(Roles.thing(w[1].toLowerCase())||Roles.field(w[1])||/^(?:Contract|CV|Dossier|Offerte|Factuur|Invoice|Quote|Paspoort|Passport|Loonstrook|Payslip|Beoordeling)$/i.test(w[1]));)start+=w[0].length;
      const v=source.slice(start,end);
      if(v.length>70||!cell.test(v)||v.split(' ').some(w=>Products.certain(w)||Roles.identity(w.toLowerCase())))continue;
      // Another kind of value in the same cell stays what it is.
      if(order.some(x=>x!==m&&x.start<end&&x.end>start&&!kinds.has(x.type)))continue;
      m.start=start;m.end=end;
    }
    // "Zijlstra, Stijn": a model often finds one half. The other half belongs to it when it
    // reads as a family name in front, or as a given name or initials behind.
    const taken=(a,b,own)=>matches.some(x=>x!==own&&x.start<b&&x.end>a);
    const family=/(?:^|[^\p{L}\d_.,;-])((?:(?:[Vv]an|[Dd]e|[Dd]er|[Dd]en|[Tt]en|[Tt]er|[Dd]i|[Dd]os|[Dd]a|[Ee]l|[Vv]on|Mac|[Uu]it) ){0,3}\p{Lu}[\p{L}'\u2019]{2,}(?:-\p{Lu}[\p{L}'\u2019]+)?), $/u;
    for(const m of matches){
     if(m.type!=='PERSON')continue;
     const v=source.slice(m.start,m.end);
     if(/^\p{Lu}[\p{L}'\u2019.-]*(?: \p{Lu}\.?)?(?: (?:van|de|der|den|ten|ter|uit|el|al|von|in|'t|la|dos|di))*$/u.test(v)){
      const left=family.exec(source.slice(Math.max(0,m.start-48),m.start));
      if(left&&!(Lexicon.known(left[1].split(' ').at(-1))&&!Surnames.has(left[1].split(' ').at(-1).toLowerCase()))&&!Roles.thing(left[1].toLowerCase())){const start=m.start-left[1].length-2;if(!taken(start,m.start,m))m.start=start}
     }
     if(/^(?:(?:[Vv]an|[Dd]e|[Dd]er|[Dd]en|[Tt]en|[Tt]er|[Dd]i|[Dd]os|[Dd]a|[Ee]l|[Vv]on|[Uu]it) ){0,3}\p{Lu}[\p{L}'\u2019-]+$/u.test(v)){
      const right=/^, ((?:\p{Lu}\.){1,4}|\p{Lu}\p{Ll}{1,14})(?: (?:van|de|der|den|ten|ter|uit|el|al|von|in|'t|la|dos|di)){0,3}(?=[\s"'<>)\]\\;|,.:]|$)/u.exec(source.slice(m.end,m.end+32));
      if(right&&(/\./.test(right[1])||Lexicon.name(right[1])||!Lexicon.known(right[1]))&&!Roles.field(right[1])&&!taken(m.end,m.end+right[0].length,m))m.end+=right[0].length;
     }
    }
    matches.sort((a,b)=>a.start-b.start||b.end-a.end);
  }

  // An unquoted scalar after a JSON key needs a label with quotes to stay valid. They are
  // written like the quotes of the key: \" inside a JSON string, "" inside a cell of a table.
  const jsonNumber=(source,start)=>{
    if (!/^-?\d/.test(source.slice(start,start+2))) return '';
    const m=/(?:^|[{,\s])(\\*"{1,8})[^"\\\r\n]{1,64}(\\*"{1,8})\s*:\s*$/.exec(source.slice(Math.max(0,start-96),start));
    if (m) return m[1]===m[2]?m[1]:'';
    // A number in a list takes the quotes of the name of the list.
    // The list may hold texts as well, so the number has to stand outside of them.
    const before=source.slice(Math.max(0,start-2000),start),list=/(\\*"{1,8})[^"\\\r\n]{1,64}(\\*"{1,8})\s*:\s*\[([^[\]{}]*)$/.exec(before);
    return list&&list[1]===list[2]&&/[[,]\s*$/.test(before.slice(-20))&&(list[3].split(list[1]).length-1)%2===0?list[1]:'';
  };

  // Detection only. The caller can combine spans across files before masking.
  function find(source, extra = [], policy = {}) {
    check(source, extra, policy);
    return scan(source, extra, policy);
  }

  function check(source, extra, policy) {
    if (source.length > (policy.workspace ? 67108864 : 1048576) || extra.length > 100 || extra.join('').length > 16384) {
      throw RangeError('Use up to 1 MiB of text and 100 terms (16 KiB total).');
    }
  }

  // Give every span its label. Labels are fixed here, before any review.
  function label(source, spans, policy = {}) {
    const state=policy.workspace || {};
    const reserved = state.reserved || new Set(source.match(token));
    const counters = state.counters || new Map();
    const labels = state.labels || new Map();
    const networks = state.networks || new Map();
    for (const span of spans) {
      const { type, start, end, hex } = span;
      span.quoted = jsonNumber(source, start);
      if (type === 'SECRET') { span.label = '[REDACTED]'; continue; }
      const value = source.slice(start, end);
      const canonical = span.client || hex || span.canon || (type==='MAC' ? value.toLowerCase().replace(/[^\da-f]/g,'') : ['USER','HOST','FIREWALL','DOMAIN','EMAIL','GUID','SID'].includes(type) ? value.toLowerCase() : value);
      // Linked notations share every key, so a later session recognizes each of them.
      const keys = span.keys || [type + '/' + canonical];
      const key = keys.find(k => labels.has(k)) || keys[0];
      let prefix = key.slice(0, key.indexOf('/')) + '_';
      if (policy.subnet && hex) {
        const bits = hex.length * 4;
        const length = bits === 32 ? (policy.prefix4 ?? 24) : (policy.prefix6 ?? 64);
        if (!Number.isInteger(length) || length < 0 || length > bits) throw RangeError('Invalid prefix length.');
        const group = bits + '/' + (BigInt('0x' + hex) >> BigInt(bits - length));
        if (!networks.has(group)) networks.set(group, networks.size + 1);
        prefix = 'NET' + String(networks.get(group)).padStart(3, '0') + '_IP';
      }
      if (!labels.has(key)) {
        let n = counters.get(prefix) || 0, name;
        do name = '[' + prefix + String(++n).padStart(3, '0') + ']'; while (reserved.has(name));
        counters.set(prefix, n);
        labels.set(key, name);
      }
      span.label = labels.get(key);
      for (const k of keys) if (!labels.has(k)) labels.set(k, span.label);
    }
    return spans;
  }

  function restore(text, mapping) {
    if (mapping.quoted?.size) {
      let i=0;
      // The quotes that were added stand on both sides and are equal.
      text=text.replace(/(\\*"{1,8})(\[[A-Z0-9]+_(?:IP)?\d{3,}\])\1|\[[A-Z0-9]+_(?:IP)?\d{3,}\]/g,(all,q,k)=>mapping.has(k||all)&&mapping.quoted.has(i++)&&k ? k : all);
    }
    const positions = new Map();
    return text.replace(token, label => {
      if (!mapping.originals?.has(label)) return mapping.get(label) ?? label;
      const i = positions.get(label) || 0;
      positions.set(label, i+1);
      return mapping.originals.get(label)[i] ?? label;
    });
  }

  function pack({ text, mapping }) {
    return JSON.stringify({ format: 'log-masker/2', text, quoted:[...(mapping.quoted||[])], pairs: [...mapping.originals] });
  }

  function unpack(text, json) {
    const data = JSON.parse(json);
    const current = data.format === 'log-masker/2';
    if ((!current && data.format !== 'log-masker/1') || data.text !== text || !Array.isArray(data.pairs)) {
      throw Error('Mapping mismatch');
    }
    const mapping = new Map();
    const occurrences = new Map();
    if (current) {
      mapping.originals = new Map();
      for (const [label] of text.matchAll(token)) occurrences.set(label, (occurrences.get(label)||0)+1);
    }
    for (const pair of data.pairs) {
      if (!Array.isArray(pair) || pair.length !== 2) throw Error('Invalid entry');
      const [key, value] = pair;
      if (typeof key !== 'string' || !/^\[[A-Z0-9]+_(?:IP)?\d{3,}\]$/.test(key) ||
          mapping.has(key)) throw Error('Invalid pair');
      if (current) {
        if (!Array.isArray(value) || value.length !== occurrences.get(key) ||
            value.some(v => typeof v !== 'string')) throw Error('Invalid occurrences');
        mapping.originals.set(key, value);
        mapping.set(key, value[0]);
      } else {
        if (typeof value !== 'string') throw Error('Invalid legacy value');
        mapping.set(key, value);
      }
    }
    if (current) { mapping.quoted = new Set(data.quoted||[]); return restore(text, mapping); }
    let size = text.length;
    for (const [label] of text.matchAll(token)) {
      size += mapping.get(label)?.length || 0;
      if (size > 16 * 1024 * 1024) throw Error('Restored document too large');
    }
    return restore(text, mapping);
  }

  return { find, label, restore, pack, unpack, parseIP:ip.parse, addresses:ip.each };
})();
if (typeof module !== 'undefined') module.exports = LogMasker;

