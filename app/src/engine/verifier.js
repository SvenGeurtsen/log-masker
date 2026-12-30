
// Second opinion on the finished output. Reads only the output text and shares no
// pattern or result with the detectors. It looks for what an identity looks like, so a
// format the detectors do not know can still raise a warning.
const OutputVerifier=(()=>{
 const label=/^\[?(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\]?$/;
 // Names of products and public documentation that identify no customer.
 const publicSite=/(?:^|\.)(?:microsoft\.com|microsoftonline\.com|windows\.com|windowsupdate\.com|office\.com|live\.com|msftconnecttest\.com|google\.com|gstatic\.com|googleapis\.com|amazonaws\.com|apple\.com|mozilla\.org|github\.com|w3\.org|xmlsoap\.org|oasis-open\.org|ietf\.org|openssh\.com|digicert\.com|verisign\.com|python\.org|nodejs\.org|debian\.org|ubuntu\.com|redhat\.com|cloudflare\.com|akamai\.net|vmware\.com|cisco\.com|paloaltonetworks\.com|fortinet\.com|mitre\.org)$/i;
 const tld='(?:com|net|org|info|biz|eu|nl|be|de|fr|uk|ie|lu|es|pt|it|at|ch|dk|se|no|fi|pl|cz|us|ca|au|nz|io|ai|app|dev|cloud|online|shop|site|tech|amsterdam|frl|gov|edu|mil|int|local|lan|corp|internal|intern|intra|example|test)';
 // Letters of names such as x64, sha256 and eth0.
 const codes=/^(?:sha|md|aes|rsa|win|ipv|ip|http|https|tls|ssl|utf|iso|base|eth|ens|eno|tun|tap|wlan|vlan|vsys|port|x|v|k|m|ms|kb|mb|gb|cve|cwe|ta|id|uid|gid|pid|tid|log|level|lvl|ver|build|rev|page|line|step|phase|stage|type|class|cat|event|case|inc|req|chg|prb|ritm|sctask|ticket|rule|sid|cpu|disk|part|sda|nvme|usb|com|lpt|hkey|ntlmv|smbv|snmpv|oauth|log4j|esmtp|ec|t|s|p|q|w|az|utc|gmt|cest|cet|datastore|ethernet|vmnic|vmk|loopback|lo|bond|gigabitethernet|tengigabitethernet|fastethernet|php|python|java|jdk|net|office|exchange|server|windows|ubuntu|debian|centos|rhel|fgt|pa|asa|tz|fy|h|a|b|c|d|e|f|g|r|n|y|z|l|o|j|i)$/i;
 function entropy(s){
  const n=new Map();for(const c of s)n.set(c,(n.get(c)||0)+1);
  return [...n.values()].reduce((h,k)=>h-k/s.length*Math.log2(k/s.length),0);
 }
 // A name for a device or account: letters that are no word, joined to a number or role.
 function shaped(token){
  const t=token.replace(/\$$/,'');
  if(t.length<4||t.length>40||/^[\da-f]+$/i.test(t)||/^\d/.test(t)||/^[\d.:_-]+$/.test(t))return null;
  if(/^[a-z]\d{5,8}$/i.test(t))return 'account';
  if(/^(?:adm|svc|sa|a|t0|t1|ext|srv)[-_.][a-z][\w.-]{2,}$/i.test(t)&&!Lexicon.known(t.replace(/^[^-_.]+[-_.]/,'')))return 'account';
  const parts=t.split(/[-_.]/),joined=parts.length>1;
  // Interior capitals with digits are random identifiers, not names people give.
  if((/[a-z]\d+[A-Z]|[A-Z]\d+[a-z]|\d[a-zA-Z]+\d+[a-zA-Z]+\d/.test(t)||/[A-Z]/.test(t.slice(1))&&/[a-z]/.test(t)&&t.length>12)&&!joined)return null;
  if(joined&&/^(?:pc|laptop|lt|ws|srv|server|dc|fs|sql|vm|nas|sw|fw|ap|printer|nb|desktop)$/i.test(parts.at(-1))&&parts.length<=4)return 'host';
  if(joined&&/^(?:pc|laptop|lt|ws|srv|dc|fs|vm|nas|sw|fw|ap|nb|desktop)$/i.test(parts[0])&&parts.length<=4&&parts.length>1)return 'host';
  const m=/^([a-z]+(?:[-_][a-z]+){0,3})[-_]?(\d{1,6})$/i.exec(t);
  if(!m)return null;
  const words=m[1].split(/[-_]|(?<=[a-z])(?=[A-Z])/);
  if(words.every(w=>codes.test(w)||Lexicon.known(w))||/^(?:us|eu|ap|sa|ca|me|af|il)-[a-z]+-\d$/.test(t))return null;
  return /^(?:[a-z]+)$/.test(m[1])&&m[2].length>=3?'account':'host';
 }
 // Two letters that start no Dutch or English word, and the ones that do.
 const initial=/^(?:[bcdfghjklmnpqrstvwxz]{2}|[aeiou]{2})/,begin=/^(?:b[lr]|c[hlr]|d[rw]|f[lr]|g[hlnr]|k[hlnrw]|p[flhrs]|qu|r[h]|s[chjklmnpqtw]|t[hrsw]|v[lr]|w[hr]|zw|a[aeiu]|e[aeiu]|i[eo]|o[aeiou]|u[i])/;
 // Is this built from everyday words, without one that a log or a program would use?
 const loose=/^(?:well|read|write|follow|sign|built|third|end|non|pre|post|self|full|half|high|low|long|short|real|run|multi|single|cross|semi|anti|auto|back|front|left|right|top|bottom|hard|soft|cold|hot|warm|stand|check|time|party|only|wide|side|based|free|less|like|proof|friendly|known|aware|safe|new|old|big|small|one|two|three|first|second|last|next|near|far|deep|fast|slow|early|late|same|day|night|work|home|life|way|man|out|off|over|under|down|through|away|hand|eye|face|head|foot|step|line|point|part|round|robin|fair|least|most|best|other|every|some|any|where|when|ever|more|with|without|how|not|and|the|for|per|all|good|bad|hide|show|hold|keep|make|take|give|call|come|goes|break|out|in|up|on|to|van|het|een|der|den|dag|jaar|uur)$/;
 const usual=w=>Lexicon.certain(w)&&!Roles.everyday(w)||Roles.technical(w)||loose.test(w)||Products.known(w)||/(?:ed|ing|(?:al|e|i|t|ed|us|ar|nt)ly|tion|ment|ness|able|ible|ful|less|ity|ous|ive|ize|ise)$/.test(w);
 const word=w=>w.length>2&&IC.isWord(w)&&!usual(w)&&!Lexicon.certain(w)&&!Roles.thing(w);
 // Ordinary English words that happen to hold two others.
 const compounds=/^(?:workspaces?|clipboards?|deadlocks?|keyboards?|notebooks?|whiteboards?|dashboards?|namespaces?|handshakes?|watchdogs?|benchmarks?|footprints?|fingerprints?|heartbeats?|bandwidth|breakdown|countdown|slowdown|lockdown|framework|warehouses?|household|midnight|afternoon|yesterday|tomorrow|birthday|smartphones?|headphones?|microphones?|loudspeakers?|newsletters?|spreadsheets?|screenshots?|thumbnails?|bookmarks?|blocklist|allowlist|checklists?|playlists?|backlog|roadmap|landmark|guidelines?|deadlines?|timelines?|pipelines?|baselines?|headlines?|airlines?|hotline|breakpoints?|checkpoints?|endpoints?|viewpoint|standpoint|stockroom|classroom|bathroom|bedroom|mushroom|overflow|underflow|overwrites?|password|passport|payload|download|upload|workload|overload|stakeholders?|shareholders?|placeholder|background|foreground|playground|underground|railroad|railway|highway|gateway|doorway|driveway|runway|subway|pathway|firewall|sandbox|mailbox|toolbox|inbox|checkbox|lightbox|jukebox|weekend|weekday|holiday|sunday|monday|lifetime|runtime|uptime|downtime|overtime|sometime|sometimes|everything|something|anything|nothing|everybody|somebody|anybody|nobody|themselves|yourself|himself|herself|itself|another|however|therefore|otherwise|likewise|meanwhile|nowadays|furthermore|nevertheless|throughout|without|within|worldwide|nationwide)$/;
 const memory=new Map();
 function joined(v){
  let r=memory.get(v);if(r!==undefined)return r;
  const parts=v.split(/[-_]|(?<=[a-z])(?=[A-Z])/).map(p=>p.toLowerCase());
  if(parts.length>1)r=parts.filter(usual).length<=(parts.length>2?1:0)&&!parts.some(p=>Roles.technical(p))&&parts.some(word)&&!Roles.fixed(v)&&!Products.known(v);
  else{
   const w=parts[0];r=false;
   if(!Lexicon.known(w)&&!compounds.test(w)&&!Products.known(w)&&!Roles.thing(w)&&!Roles.field(w)&&!/(?:ed|ing|ly|tion|ment|ness|able|ible|ful|less|ity|ous|ive|ize|ise|heid|baar|lijk)s?$/.test(w))
    for(let i=4;i<=w.length-4&&!r;i++){const a=w.slice(0,i),b=w.slice(i);r=word(a)&&(word(b)||Roles.everyday(b)&&!usual(b))||Roles.everyday(a)&&!usual(a)&&word(b)}
  }
  if(memory.size<50000)memory.set(v,r);return r;
 }
 function scan(text){
  const out=[],named=[],facts=[];
  const known=k=>{const r=Roles.field(k);return !!r?.technical&&!r.neutral};
  Fields.each(text,f=>{named.push(f);if(known(f.key)&&!/\s/.test(f.value.trim()))facts.push([f.start,f.start+f.value.length])});
  Fields.table(text,f=>{named.push(f);if(known(f.key)&&!/\s/.test(f.value))facts.push([f.start,f.start+f.value.length])});
  facts.sort((a,b)=>a[0]-b[0]);
  const fact=at=>{let l=0,h=facts.length;while(l<h){const m=(l+h)>>1;if(facts[m][0]<=at)l=m+1;else h=m}for(let i=l-1;i>=0&&i>l-8;i--)if(facts[i][1]>at)return true;return false};
  // The names of the columns of a table: a row without numbers, above a row with as many cells.
  const heads=[];{
   const rows=[...text.matchAll(/[^\r\n\u2028]+/g)].slice(0,4000);
   for(let i=0;i+1<rows.length;i++){
    const a=rows[i][0],b=rows[i+1][0];if(a.length>2000||/[\d@=[\]{}:]/.test(a)||/^[\s|:+-]*$/.test(a))continue;
    const n=x=>/[;\t|]/.test(a)?x.split(/[;\t|]/).length:a.includes(',')?x.split(',').length:x.trim().split(/ {2,}/).length;
    if(n(a)>2&&(n(a)===n(b)||/^[\s|:+=-]*[=-]{3}[\s|:+=-]*$/.test(b))&&!(i&&heads.length&&heads.at(-1)[1]===rows[i].index-1))heads.push([rows[i].index,rows[i].index+a.length]);
   }
  }
  const inHead=at=>heads.length>0&&heads.some(h=>h[0]<=at&&at<h[1]),names=Fields.heads(text),inNames=at=>{let l=0,h=names.length;while(l<h){const m=(l+h)>>1;if(names[m][1]<=at)l=m+1;else h=m}return l<names.length&&names[l][0]<=at};
  const add=(level,type,start,end)=>{
   const v=text.slice(start,end).replace(/^["'(<[{]+|["')>\]},;]+$/g,'');
   if(!v||label.test(text.slice(start,end))||label.test(v)||/^(?:REDACTED|[A-Z0-9]+_(?:IP)?\d{3,})/.test(v))return;
   if(level!=='critical'&&names.length&&inNames(start))return;
   // A name that is built from words of computing names a rule, a job, a metric or a file.
   if(level==='medium'&&(/^[\w.-]+$/.test(v)&&Roles.term(v)&&!Slots.service(v)||inHead(start)&&!/\d/.test(v)))return;
   out.push({level,type,start,end});
  };
  const each=(level,type,re,test)=>{for(const m of text.matchAll(re)){const v=m[1]??m[0],end=m.index+m[0].length;if(!test||test(v,m))add(level,type,end-v.length,end)}};

  // Credentials.
  for(let at=text.indexOf('PRIVATE KEY');at>=0;at=text.indexOf('PRIVATE KEY',at+11)){
   const body=/[A-Za-z0-9+/=]{16,}/.exec(text.slice(at+11,at+400));
   if(body)add('critical','Private key',at+11+body.index,at+11+body.index+body[0].length);
  }
  each('critical','Token prefix',/\b(?:A[KS]IA[0-9A-Z]{12,}|gh[a-z]_\w{16,}|github_pat_\w{10,}|glpat-[\w-]{10,}|xox[a-z]-[\w-]{8,}|eyJ[\w-]{6,}\.[\w-]{6,}|AIza[\w-]{20,}|sk[-_](?:live|test|ant|proj)?[\w-]{16,})/g);
  each('high','Possible password',/\b(?:password|passwd|passphrase|pwd|wachtwoord|secret)\b["']?[ \t]*(?:[:=]|is|was)[ \t]*["']?((?![\/~])[^\s"',;\[]{4,})/gi,v=>/\d|[^\w.-]/.test(v)&&!Lexicon.known(v)&&!(/^[A-Z\d_]+$/.test(v)&&Roles.term(v)));
  each('high','Possible command-line password',/\s-(?:p|pw)[ =]?([^\s"'-][^\s"']*[\d!@#$%^&*][^\s"']*)/g,(v,m)=>!/^\d{1,5}(?::\d+)?$/.test(v));
  each('high','Possible password',/(?<=\s)[/:|] ((?=[^\s"']*[A-Za-z])(?=[^\s"']*\d)(?=[^\s"']*[!@#$%^&*?])[^\s"',;]{8,})/g,v=>!/^%[A-Z][A-Z\d_]*-|\[[A-Z0-9]+_\d+\]?|\[REDACTED|^[\w.-]+=/.test(v)&&!Roles.object(v)&&!Roles.port(v));
  // Encoded PowerShell is not decoded by the detectors.
  each('high','Encoded command not inspected',/\s-e(?:nc|ncodedcommand|c)?\s+["']?([A-Za-z0-9+/]{16,}={0,2})/gi);

  // Addresses in a form that survived.
  each('high','IP address',/(?<![\w.:-])((?:\d{1,3}\.){3}\d{1,3})(?![\w.]*\.\d|\w)/g,v=>{const o=v.split('.').map(Number);return o.every(n=>n<256)&&!/^(?:0\.0\.0\.0|127\.0\.0\.1|255\.)/.test(v)&&(o[0]>9||o[0]===5||o[0]===8||o[0]===1)});
  each('high','Obfuscated IP address',/(?<![\w-])\d{1,3}(?:\[\.\]|\(\.\)|\[dot\])\d{1,3}(?:\[\.\]|\(\.\)|\[dot\]|\.)\d{1,3}(?:\[\.\]|\(\.\)|\[dot\]|\.)\d{1,3}/gi);
  each('medium','Address in a name',/\bip[-_]((?:\d{1,3}[-_]){3}\d{1,3})(?![\d-])/gi);
  each('high','Email address',/(?<![\w.+%-])([\w.+-]{1,64}(?:@|%40|\[@\]|\(at\)|\[at\])(?!\[)[a-z0-9-]+(?:(?:\.|\[\.\])[a-z0-9-]+)+)/gi);
  each('medium','MAC address',/(?<![\w:-])((?:[\da-f]{2}[:-]){5}[\da-f]{2}|(?:[\da-f]{4}\.){2}[\da-f]{4})(?![\w:-])/gi);
  each('high','Personal number',/\b(?:bsn|burgerservice\w*|iban|rekening\w*|creditcard|tel(?:efoon)?|mobiel|phone)\b[^\d\r\n\u2028\[]{0,20}((?:[A-Z]{2}\d{2} ?)?\d[\d .-]{6,}\d)/gi);
  each('medium','Partly masked user folder',/[\\/]Users[\\/]+\[[A-Z]+_\d+\]([ .][^\\/\r\n\u2028]+)(?=[\\/])/gi);

  // Domain\user, but not a file path or registry key.
  each('high','Windows account',/(?<![\w\\/:.%-])((?!(?:HK[A-Z_]+|BUILTIN|SYSTEM32|WINDOWS|SOFTWARE|MICROSOFT)\\)[A-Za-z][\w.-]{1,30}\\{1,2}[A-Za-z][\w.$-]{1,40})(?![\w\\.-]|\s?\\)/g,v=>!/\.(?:exe|dll|ps1|cmd|bat|sys|log|txt|docx?|xlsx?|pdf|zip)$/i.test(v)&&!/^(?:NT|AUTHORITY|SERVICE|LOCAL)\\/i.test(v));
  each('high','Domain name',new RegExp('(?<![\\w@./\\\\-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.){1,6}'+tld+')(?![\\w.-]*\\w|\\()','g'),v=>!publicSite.test(v)&&!/^(?:e|i|a|n)\.[a-z]/.test(v));
  each('medium','Cloud account number',/\barn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):/g);

  // Tokens that look like a device or account name.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=?-])[A-Za-z][\w-]*\$?(?![\w@\\]|\.\w|-\w)|(?<=[=:"'(\s/\\])[A-Za-z][\w-]*\d(?=["')\s,;/\\]|$)/g)){
   if(text[m.index-1]==='['&&/^[A-Z0-9]+_(?:IP)?\d{3,}$/.test(m[0]))continue;
   const kind=shaped(m[0]),end=m.index+m[0].length;
   // An account prefix says enough, also in a field about something else.
   if(!kind||!/^(?:svc|adm|sa|ext)[-_.][a-z]/i.test(m[0])&&(Roles.taglike(m[0])||Roles.object(m[0])||Roles.port(m[0])||fact(m.index))||/^\s*(?:=|"\s*:)/.test(text.slice(end,end+8))||Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(end,end+24)))continue;
   add('medium',kind==='host'?'Possible device name':'Possible account name',m.index,end);
  }
  // A machine keeps the form of its name, also in a field about something else.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&?-])[A-Za-z][\w-]*\d?[A-Za-z\d](?![\w@\\(-]|\.\w|\s?=(?!=)|["']\s*:)/g))if(fact(m.index)&&(DeviceNames.kind(m[0])==='host'||/^[a-z]+-[a-z]+$/.test(m[0]))&&(DeviceNames.strong(m[0])||DeviceNames.formal(m[0])||Roles.theme(m[0].replace(/[-_]?(?:\d{1,3}|[a-z])$/,''))||/^[a-z]+-[a-z]+$/.test(m[0])&&m[0].split('-').every(w=>NameThemes.has(w)))&&!Roles.term(m[0])&&!Products.known(m[0])&&!Roles.port(m[0]))add('medium','Possible device name',m.index,m.index+m[0].length);
  // The same forms anywhere else, also in a path or in a field about something else: a role
  // with a place, a theme with a number, the name of a person, a letter with a long number.
  for(const m of text.matchAll(/(?<![\w@%&?-]|[A-Za-z]\.)[A-Za-z][\w-]*(?:\.[a-z][\w-]*)*(?![\w@-]|\.\w|\s?=(?!=)|["']\s*:)/g)){
   const v=m[0];if(v.length<4||v.length>40||!/[\d._-]/.test(v)||/^[A-Z\d]+_(?:IP)?\d{3,}$/.test(v)||Roles.port(v)||Roles.term(v)||Products.known(v)&&!/^E\d{5}$/.test(v)&&!DeviceNames.formal(v)||v.includes('.')&&DomainNames.real(v))continue;
   const theme=/^([a-z]{4,})(?:[-_]?\d{1,4}|-[a-z])$/.exec(v),number=/^[A-Za-z]\d{5,7}$/.test(v)&&!/^[a-f][\da-f]+$/.test(v)&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),'');
   if(DeviceNames.formal(v)||DeviceNames.strong(v)||theme&&Roles.theme(theme[1]))add('medium','Possible device name',m.index,m.index+v.length);
   else if(Surnames.personal(v)||number&&!fact(m.index))add('medium','Possible account name',m.index,m.index+v.length);
  }
  // An ordinary English word where a Dutch sentence names a machine or an account: "op larch
  // als". A Dutch sentence has no other use for it, unless computing uses the word itself.
  const ordinary=v=>IC.isWord(v)&&!Lexicon.certain(v)&&!Terms.strong(v)&&!Terms.weak(v)&&!Roles.thing(v)&&!Roles.technical(v)&&!Roles.everyday(v)&&!Roles.field(v)&&!Products.known(v)&&!Roles.port(v)&&!/(?:ed|ing|ly|en|er|el|t|d|ion|ie|ment|ity|ous|ive|al)$/.test(v);
  for(const m of text.matchAll(/(?<![\w-])(?:op|aan|tot|vanaf|naar|via|bij|door|als|van) ([a-z]{4,15})(?= (?:als|voor|op|in|bij|van|is|was|en|met|aan|heeft|staat|gaat|kan|naar|om|sinds|niet|weer)\b|[.,;:)]|\s*$)/gm))if(ordinary(m[1]))add('medium',/^(?:door|als)/.test(m[0])?'Possible account name':'Possible device name',m.index+m[0].length-m[1].length,m.index+m[0].length);
  // A word for a machine right in front, also when the name behind it reads like a list or a panel.
  for(const m of text.matchAll(/(?<![\w-])(?:[Ww]erkplek|[Ww]orkstation|[Ww]erkstation|[Tt]erminal|[Ll]aptop|[Cc]omputer|[Tt]oestel|[Aa]pparaat|[Pp]rinter|[Hh]ost|[Mm]achine|[Kk]assa|[Kk]iosk|[Tt]ablet) ([a-z]{3,}(?:-[a-z]{3,}){0,2}[-_]?\d{1,4}|[a-z]{3,}-[a-z]{3,})(?![\w@\\(=:-]|\.\w)/g))if(!Roles.port(m[1])&&!Products.known(m[1])&&(!Roles.fixed(m[1])||/\d$/.test(m[1])&&Roles.pieces(m[1]).filter(w=>/[a-z]/.test(w)).every(w=>Roles.weak(w)&&!/^(?:error|version|versie|type|model|line|page|part|step|level|stage)$/.test(w))))add('medium','Possible device name',m.index+m[0].length-m[1].length,m.index+m[0].length);
  // The number of an employee between two of such words: "geplaatst via 704188 op".
  for(const m of text.matchAll(/(?<![\w-])(?:via|voor|door|by|for|namens) (\d{5,8})(?= (?:op|on|bij|at|from|vanaf)\b)/g))if(!Numbers.date(m[1]))add('medium','Possible account number',m.index+m[0].length-m[1].length,m.index+m[0].length);
  // The form of a name in a place that says nothing about it, while its words do not belong
  // to the vocabulary of logs. Nobody but the reader can decide what it is.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=?-])[A-Za-z]\w*(?:[-_]\w+)*(?![\w@\\(-]|\.\w|\s?=(?!=)|["']\s*:)/g))
   if(!/^[A-Z\d]+_(?:IP)?\d{3,}$/.test(m[0])&&(Roles.doubtful(m[0])||Roles.odd(m[0]))&&Slots.kind(m[0])&&!Roles.taglike(m[0])&&!fact(m.index)&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium',Roles.accountLike(m[0])?'Possible account name':'Possible device name',m.index,m.index+m[0].length);
  // A word that people like to give to machines, or an account made from a family name. A log
  // has no other use for them. Behind an article it is an ordinary word.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&-])(?:[a-z]{4,16}|[A-Z]{4,16})(?![\w@\\(-]|\.\w|\s?=(?!=)|["']\s*:)/g)){
   const own=Surnames.account(m[0])||/^[a-z]/.test(m[0])&&Lexicon.name(m[0])&&!IC.isWord(m[0]);if(!own&&!Roles.theme(m[0])||fact(m.index)&&!(/[a-z]/.test(m[0])&&NameThemes.has(m[0]))||Roles.field(m[0])||Products.certain(m[0]))continue;
   const before=text.slice(Math.max(0,m.index-48),m.index);
   if(own||!/(?:^|[^\p{L}])(?:a|an|the|de|het|een|this|that|these|those|dit|dat|deze|die|my|your|our|his|her|their|its|mijn|uw|jouw|onze|ons|zijn|haar|hun|no|some|every|each|geen|elke?|een) $/iu.test(before)&&!Roles.labelled(before,text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium',own?'Possible account name':'Possible device name',m.index,m.index+m[0].length);
  }
  // A number that starts with a zero is no amount. In a slot of its own it numbers someone.
  for(const m of text.matchAll(/(?<=^|[\s;|,(<>[="'#])0\d{4,8}(?=[\s;|,)>\]<"'?!]|\.(?:\s|$)|:\s|$)/gm))if(!fact(m.index)&&/[1-9]/.test(m[0])&&!/(?:code|error|err|fout|status|0x|hex|zip|postcode|tel\w*|phone|mobiel|case|order|ticket|zaak|logid|serial|serie|sn|version|versie|build)["']?\s*[:=#]?\s*["'(]?$/i.test(text.slice(Math.max(0,m.index-16),m.index)))add('medium','Possible account number',m.index,m.index+m[0].length);
  // Two or three letters with a number is the way many employers number their staff: kl11464.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=:#-])([a-z]{2,3})\d{3,6}(?![\w@\\-]|\.\w)/g))if(!codes.test(m[1])&&!Terms.strong(m[1])&&!Roles.port(m[0])&&!Products.known(m[0])&&!Roles.thing(m[1])&&!fact(m.index)&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium','Possible account name',m.index,m.index+m[0].length);
  // Four or five consonants in a row are no word: an account of three or four letters often
  // looks like that. Computing has its own list of such codes.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=:#'-])[bcdfghjklmnpqrstvwxz]{4,5}(?![\w@\\(.:=-]|\s?=)/g))if(!Lexicon.known(m[0])&&!Terms.strong(m[0])&&!Terms.weak(m[0])&&!Roles.weak(m[0])&&!Products.known(m[0])&&!Roles.port(m[0])&&!fact(m.index)&&!/^(?:mgmt|bldg|strt|wght|lngth|cntr|cntrl|ctrl|pwrd|psswd|xfrm|smtp|smtps|dhcp|https?|ftps|ldaps?|pptp|lltd|snmp|mdns|rtsp|rtmp|wlan|vlan|vxlan|svchst|bgnd|dbms|rdbms|cfgs|msgs|pkts|pckts|grps|rsyslg|ntfs|zstd|bzip|gzip|html|xhtml|yml|rwxr|drwx|wmic|wbem|nvme|vrrp|hsrp|lldp|glbp|mbps|kbps|gbps|kwh|rpms|dpkg|mdlz|tmpl|smbd|nmbd|sshd|ntpd|httpd|vsftpd)$/.test(m[0])&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),''))add('medium','Possible account name',m.index,m.index+m[0].length);
  // Someone who is addressed or who says something in a chat: "@mbos kun je", "<mbos> ok".
  for(const m of text.matchAll(/(?<![\w.@\/])@([a-z][a-z\d._-]{2,30})(?=[ ,:!?]|\.(?:\s|$)|$)|(?<=^|[\]\d] )<([A-Za-z][\w.-]{2,30})>(?= \S)/gm)){const v=(m[1]||m[2]).replace(/\.$/,'');if(!Lexicon.certain(v)&&!Roles.field(v)&&!/^(?:here|channel|everyone|all|iedereen|media|import|param|return|override|deprecated|see|since)$/.test(v))add('medium','Possible account name',m.index+m[0].indexOf(v),m.index+m[0].indexOf(v)+v.length)}
  // A folder or a part of a path that carries the name of its owner.
  for(const m of text.matchAll(/(?<=[\w:.][\\/]{1,16})([A-Za-z][\w.-]{3,30})(?=[\\/])/g))if(!Roles.file(m[0])&&!Roles.term(m[0])&&(Surnames.account(m[0])||Surnames.personal(m[0])||Roles.odd(m[0])||NameThemes.has(m[0])||Lexicon.name(m[0])&&/^[a-z]/.test(m[0])))add('medium','Possible account name',m.index,m.index+m[0].length);
  // Letters without a vowel and three digits: dkqz314.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=:#-])(?:[bcdfghjklmnpqrstvwxz]{4}|[a-z]\d[a-z]{3})\d{3}[a-z]?(?![\w@\\-]|\.\w)/g))if(!fact(m.index)&&!Products.known(m[0])&&!Roles.term(m[0])&&!Roles.port(m[0]))add('medium','Possible device name',m.index,m.index+m[0].length);
  // Someone who speaks: "Karim: hi", "[08:50] Lotte: hello", "comment from Karim:".
  for(const m of text.matchAll(/(?:^|[\u2028])[ \t]*(?:[[(<]?[\d:.T -]{4,24}[\])>]?[ ]{1,3})?(\p{Lu}\p{Ll}{2,14})(?=: \p{L})/gmu)){const v=m[1];if(Lexicon.name(v)||Surnames.has(v.toLowerCase())&&!Lexicon.known(v))add('medium','Possible person name',m.index+m[0].length-v.length,m.index+m[0].length)}
  for(const m of text.matchAll(/(?<![\p{L}\d_.@\\/-])\p{Lu}\p{Ll}{2,14}(?![\p{L}\d_@\\/-]|\.\w|\s?=|["']\s*:)/gu))if(Lexicon.name(m[0])&&!IC.isWord(m[0].toLowerCase())&&!fact(m.index))add('medium','Possible person name',m.index,m.index+m[0].length);
  // Twelve hexadecimal digits in a slot of their own can be a hardware address.
  for(const m of text.matchAll(/(?<=^|[\s;|,(<[])(?=[\da-f]*\d[\da-f]*\d)(?=[\da-f]*[a-f][\da-f]*[a-f])[\da-f]{12}(?=[\s;|,)>\]]|$)/gim))if(!/(?:commit|hash|digest|sha\d*|rev|revision|build|image|layer|id|token|key|serial|container)["']?\s*[:=#]?\s*["'(]?$/i.test(text.slice(Math.max(0,m.index-20),m.index)))add('medium','Possible hardware address',m.index,m.index+12);
  // An initial in front of a surname makes a beginning that no word has: mvos, tvermond.
  for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   if(row[0].length>2000)continue;
   for(const m of row[0].matchAll(/(?<![\w[\].@\\/$%&=:"'-])([a-z])([a-z]{3,13})\d{0,3}(?![\w=(@\\/-]|\.\w|["']?\s*[:=])/g)){
    const v=m[1]+m[2];
    if(!initial.test(v)||begin.test(v)||!/^(?:[aeiou]|(?:sch|[bcdfgkpt][lr]|s[cklmnptw]|[bcdfghjklmnprstvwz]|ch|gh|kn|ph|qu|sh|th|tw|zw|vl|vr|wr|wh)[aeiouy])/.test(m[2])||!/[aeiouy][a-z]*[bcdfghjklmnpqrstvwxz]/.test(m[2])||Lexicon.known(v)||Lexicon.certain(m[2])||Products.known(v)||Roles.port(m[0])||Terms.strong(v)||Roles.thing(v)||Roles.field(v))continue;
    if((row[0].match(/(?<![\w=])[a-z]{2,}(?![\w=])/gi)||[]).length>3||/\b(?:by|door|for|voor|as|als|user|account|session|sessie|login) $/i.test(row[0].slice(0,m.index)))add('medium','Possible account name',row.index+m.index,row.index+m.index+m[0].length);
   }
  }
  // A word with a capital right behind a masked name is often the rest of it.
  for(const m of text.matchAll(/\[(?:PERSON|ORG|LOCATION|CLIENT)_\d+\] ((?:\p{Lu}\p{Ll}[\p{L}'\u2019-]+(?: |(?![\p{L}\d_])))+)(?!\s*[:=])/gu)){
   const words=m[1].trim().split(' ');
   if(!words.every(w=>Lexicon.certain(w)||Products.known(w)||Roles.field(w)))add('medium','Rest of a name',m.index+m[0].length-m[1].length,m.index+m[0].length-m[1].length+m[1].trim().length);
  }
  // Everyday words that no log uses, joined into one name: heronmill would be one, and so
  // would mossy-pond-pier. With capitals, as in RustyMill, only where a machine is expected,
  // because programs are named like that too. With an underscore it is often a metric.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=?-])(?:(?<=\b(?:[Oo]n|[Oo]p|[Ff]rom|[Vv]an(?:af)?|[Tt]o|[Nn]aar|[Vv]ia|[Ww]ith|[Hh]ost|[Ss]erver) )[A-Z][a-z]{2,}(?:[A-Z][a-z]{2,}){1,2}|[a-z]{8,20}|[a-z]{3,}(?:-[a-z]{3,}){1,3})\d{0,3}(?![\w@\\(-]|\.\w|\s?=(?!=)|["']?\s*:\s*["'[{\d])/g))
   if(!fact(m.index)&&joined(m[0].replace(/\d+$/,''))&&m[0].replace(/\d+$/,'').split(/-|(?<=[a-z])(?=[A-Z])/).some((w,i,a)=>a.length<2||NameThemes.has(w.toLowerCase()))&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium','Possible device name',m.index,m.index+m[0].length);
  // A machine name in a field about something else.
  for(const m of text.matchAll(/(?<=[=:"'\s|;[/\\])[A-Za-z][A-Za-z\d-]{4,30}(?=["'\s|;,\]/\\)]|$)/gm))if(/\d/.test(m[0])&&DeviceNames.kind(m[0])==='host'&&!(Roles.sited(m[0])&&fact(m.index))&&!Roles.object(m[0])&&!/^(?:us|eu|ap|sa|ca|me|af|il)-[a-z]+-\d$/.test(m[0])&&!Products.known(m[0])&&!Roles.port(m[0]))add('medium','Possible device name',m.index,m.index+m[0].length);
  // Two capitalised words with a number, such as CopperDesk7, and a role with a number.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=:#-])(?:(?:[A-Z][a-z]{2,}){2,3}\d{1,3}|(?:bkp|backup|mail|web|db|app|term|vpn|srv|file|print|prn|rds|sql|mon|ldap|cache|proxy|kiosk|kassa|balie|cam|nas|host|server)-?\d{1,3})(?![\w@\\-]|\.\w)/g))if(!fact(m.index)&&!Roles.port(m[0])&&!Products.known(m[0])&&!(/^[A-Z]/.test(m[0])&&!m[0].replace(/\d+$/,'').split(/(?<=[a-z])(?=[A-Z])/).some(w=>Roles.fixture(w.toLowerCase())||NameThemes.has(w.toLowerCase())||Lexicon.name(w)))&&(!Roles.object(m[0])||/\d\d$/.test(m[0]))&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium','Possible device name',m.index,m.index+m[0].length);
  // "* mbos: account re-enabled": who or what a line of a list is about.
  for(const m of text.matchAll(/^[ \t]*(?:[-*\u2022][ ]+)?([A-Za-z][\w.-]{2,40})(?=: [^\s\d[])/gm)){const v=m[1];if(!Lexicon.certain(v)&&!Roles.field(v)&&!Roles.object(v)&&!Products.known(v)&&!Roles.port(v)&&(Lexicon.name(v)&&/^[a-z]/.test(v)||/\d/.test(v)&&/[a-z]{2}/i.test(v)||/^[a-z]{5,}$/.test(v)&&!Lexicon.known(v)))add('medium',/\d/.test(v)?'Possible device name':'Possible account name',m.index+m[0].length-v.length,m.index+m[0].length)}
  // An ordinary word right after "op" or "on" with nothing behind it: "staat klaar op juniper."
  for(const m of text.matchAll(/(?<![\w-])(?:op|vanaf|on|from|onto|via|reach|bereikt?) ([a-z]{4,20})(?=[.,;:)]|\s*[\r\n\u2028]|\s*$| \()/g)){const v=m[1];if((!Lexicon.certain(v)&&!Roles.thing(v)&&!Roles.field(v)&&!Products.known(v)||Roles.theme(v))&&!/^(?:hold|demand|purpose|behalf|track|board|duty|premise|premises|vacation|leave|sight|schedule|average|paper|afstand|locatie|slot|zijn|haar|deze|mijn|onze|afroep|aanvraag|scratch|home|abroad|above|below|there|here|where|afwijkingen|orde|kantoor|vakantie|verzoek)$|(?:ing|day|dag|heid|ning|tie|ment)$/.test(v))add('medium','Possible device name',m.index+m[0].length-v.length,m.index+m[0].length)}
  // "saffron heeft nog een vraag": someone who does something at the start of a sentence.
  for(const m of text.matchAll(/(?<=^|[.!?:] |, |\n)([a-z][a-z.\d_-]{3,30})(?= (?:heeft|belde|belt|meldt|meldde|vraagt|vroeg|wil|zegt|zei|called|says|said|asked|reported|reports|wants|has not|hasn't|executes)\b)/g)){const v=m[1];if(!Lexicon.certain(v)&&!Roles.thing(v)&&!Roles.object(v)&&!Products.known(v))add('medium','Possible account name',m.index,m.index+v.length)}
  // The same behind a word for an account, also when the name is a word of the log itself:
  // "gebruiker rietgors krijgt", "account rietgors at".
  for(const m of text.matchAll(new RegExp('(?<![\\w-])'+Roles.accountCue+'[ ]([a-z]{4,20})(?=[ ](?:is|was|has|had|heeft|had|krijgt|kan|kon|kreeg|werd|wordt|blijft|meldt|at|from|on|op|vanaf|bij|cannot|can|could|gets|got|keeps|after|na|sinds|since|tries|reset|gereset|geblokkeerd|locked|disabled|gewijzigd)\\b|[.,;:]?\\s*$)','gm'))){const v=m[1];if(!Lexicon.small(v)&&!Roles.identity(v)&&!/^(?:name|naam|policy|type|status|group|groep|management|beheer|lockout|creation|creatie|service|dienst|session|sessie|data|settings|instellingen|profile|profiel|roles?|rol|info|logs?|failed|success|disabled|locked|enabled|gesloten|geblokkeerd|aangemaakt|verwijderd|requests?|errors?|access|toegang|review|audit|sync|changes?|import|export|activity|details?|rights?|rechten|kwam|kwamen|komt|ging|gaat|loopt|liep|incorrect)$|(?:ed|ing|tie|heid|ment|ion|elijk|baar)$|^(?:ge|ver|be|ont|her|inge|uitge|aange|afge|opge)\w+(?:[dt]|en)$/.test(v))add('medium','Possible account name',m.index+m[0].length-v.length,m.index+m[0].length)}
  // "by saffron)": an ordinary word where an account belongs.
  for(const m of text.matchAll(/\b(?:[Bb]y|[Dd]oor|[Aa]s|[Aa]ls|[Vv]oor|[Ff]or) ([a-z]{4,20})(?=\s*(?:[|;)\]]|[\r\n\u2028]|$))/g)){const v=m[1];if(!Lexicon.certain(v)&&!Roles.thing(v)&&!Roles.field(v)&&!Products.known(v)&&!/(?:ing|day|dag|heid|ning|tie|ment|elf|elves)$/.test(v))add('medium','Possible account name',m.index+m[0].length-v.length,m.index+m[0].length)}
  // A word with a number behind a hyphen, such as basalt-09, that names no rule or phase.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=-])([a-zA-Z]{4,14})-\d{2,3}(?![\w@\\-]|\.\w)/g))if(!Lexicon.certain(m[1])&&!Roles.thing(m[1])&&!Roles.object(m[0])&&!Roles.field(m[1])&&!Products.known(m[1])&&!fact(m.index)&&!Roles.port(m[0])&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium','Possible device name',m.index,m.index+m[0].length);
  // Two everyday words that no log uses, joined by a hyphen: quiet-harbour.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=-])([a-z]{3,14})-([a-z]{3,14})(?![\w@\\-]|\.\w|\s*[=(])/g)){
   const usual=w=>Lexicon.certain(w)||Roles.thing(w)||Roles.field(w)&&!Roles.host(w)||Products.known(w)||/^(?:well|read|follow|sign|built|third|end|non|pre|post|self|full|half|high|low|long|short|real|run|multi|single|cross|semi|anti|auto|back|front|left|right|top|hard|soft|cold|hot|stand|check|time|party|only|wide|side|based|free|less|like|proof|friendly|known|aware|safe|new|old|big|small|one|two|three|first|second|last|next|near|far|deep|fast|slow|early|late|same|day|night|work|home|life|way|man|out|off|over|under|down|through|away|hand|eye|face|head|foot|step|line|point|part|half)$/.test(w)||/(?:ed|ing|ly)$/.test(w);
   if((NameThemes.has(m[1])||NameThemes.has(m[2])||/^(?:rood|rode|blauwe|groene|gele|witte|zwarte|grijze|bruine|oude|jonge|stille|snelle|trage|kleine|grote|wilde|warme|koude|zachte|harde|lange|korte|hoge|lage|vrolijke|gouden|zilveren|donkere|lichte|dappere|slimme)$/.test(m[1]))&&!usual(m[1])&&!usual(m[2])&&!fact(m.index)&&!Roles.object(m[0])&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium','Possible device name',m.index,m.index+m[0].length);
  }
  // Short codes that mix letters and digits, such as nk4-p8t and k4tm7w.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=:#-])(?:[a-z]{1,3}\d{1,2}-[a-z]\d[a-z\d]|[a-f]\d{5}|(?=[a-z\d]*[g-z])[a-z]\d[a-z]{1,2}\d[a-z\d]{1,3})(?![\w@\\-]|\.\w)/g))if(!fact(m.index)&&!Products.known(m[0])&&!Roles.port(m[0]))add('medium',m[0].includes('-')?'Possible device name':'Possible account name',m.index,m.index+m[0].length);
  // Places that ask for a name. An ordinary word may be one there, so only the words that
  // every log uses are left out, and names that say they are a rule, a job or a release.
  const readable=v=>v.length>1&&!/^0x/i.test(v)&&!Roles.file(v)&&!Products.known(v)&&!/\.(?:exe|dll|sys|service|socket|sh|ps1|py|js)$/i.test(v)&&!Lexicon.certain(v)&&!Roles.fixed(v)&&!Roles.port(v)&&!/^[\d.,:%+-]+$/.test(v)&&!/^(?:localhost|any|all|self|other|yes|no|none|null|unknown|n\/a|mobile|tablet|phone|browser)$/i.test(v);
  for(const f0 of named)for(const f of (/^[\w.-]+(?:, ?[\w.-]+){1,5}$/.test(f0.value.trim())&&!f0.cell?[...f0.value.matchAll(/[\w.-]+/g)].map(x=>({...f0,value:x[0],start:f0.start+x.index,loose:false})):[f0])){
   // A number in a field for a person, or a long one in a field that nobody knows.
   const digits=f.value.trim(),name=f.owner||f.key,about=(r=>r?.neutral?null:r)(Roles.about(name));
   if(/^\d{3,12}$/.test(digits)&&!Numbers.date(digits)&&(about?.type==='USER'?!KnownSource.counted(name)||/uid$/i.test(name)&&digits.length>4&&digits.length<9:(Roles.about(name)?.either&&digits.length>4&&(digits.length<10||digits[0]==='0'))||!about&&digits.length>4&&digits.length<10&&Roles.personal(name)&&!f.inner)){const at=f.start+f.value.indexOf(digits);add('medium','Possible account number',at,at+digits.length);continue}
   if(about?.type==='USER'&&about.strong&&Slots.service(digits)&&!Roles.file(digits)){const at=f.start+f.value.indexOf(digits);add('high','Readable identity field',at,at+digits.length);continue}
   const role=about,v=f.value.trim(),first=(/^[^\s,;()[\]]+/.exec(v)||[''])[0].replace(/[.:]+$/,''),start=f.start+f.value.indexOf(v);
   if(!first||v[0]==='['||/[\\/=<>{}]/.test(first)||/^[\da-f-]{24,}$/i.test(first)||f.loose&&first.length<v.length&&!/[\d-]/.test(first))continue;
   if(role?.type&&['USER','HOST'].includes(role.type)){
    // The source of a record can be a table. A machine has no underscore in its name.
    if(role.type==='HOST'&&!role.strong&&first.includes('_')&&DeviceNames.kind(first)!=='host')continue;
    // A collector can be a program, and a subject a text. Their value has to look like a name.
    if(role.soft&&(Roles.term(first)||Roles.file(first))||role.guess&&(first!==v||!Roles.nameLike(first)||Roles.term(first)||Roles.settled(first)&&!Roles.foreign(first)))continue;
    if(role.type==='HOST'&&!role.strong&&first===v&&/^[a-z]{4,15}$/.test(v)&&ordinary(v))add('medium','Possible device name',start,start+v.length);
    if(readable(first)&&(Roles.login(f.key)||!Roles.term(first)&&!(/^\p{Lu}\p{Ll}+$/u.test(first)&&(w=>Terms.strong(w)||Roles.thing(w)||Roles.everyday(w))(first.toLowerCase())))&&(role.strong||Roles.nameLike(first)))add(role.guess?'medium':'high','Readable identity field',start,start+first.length)}
   // An unknown field with one value that has the form of a name.
   else if(!role&&/^\p{Lu}\p{Ll}{2,}$/u.test(v)&&Lexicon.name(v))add('medium','Possible name in an unknown field',start,start+v.length);
   else if(!role&&!f.inner&&first===v&&(k=>/^(?:code|person|theme)$/.test(k)||k==='pair'&&v.split('-').some(w=>Roles.theme(w))||k==='word'&&v.length<7&&!IC.isWord(v))(Slots.kind(v))&&!Roles.settled(v)&&f.key.length>1&&v.length<40&&/^[A-Za-z]/.test(v)&&!/[:]|\..*\./.test(v)&&!/^(?:sha\d*|md5|fingerprint|hash|hmac|serial|sn|version|v|ver)$/i.test(f.key)&&readable(v)&&Roles.nameLike(v)&&(/[A-Za-z]{2}.*\d/.test(v)||/^[a-z]{4,}$|^[A-Z]{5,}$/.test(v)&&!Lexicon.known(v)||/[a-z][._-][a-z]/.test(v)&&!Roles.pieces(v).every(p=>Lexicon.known(p)))&&!Roles.labelled('',text.slice(start+v.length,start+v.length+24)))add('medium','Possible name in an unknown field',start,start+v.length);
  }
  // A record of named values that holds a person, a firm or an address but no account or no
  // machine: the value that looks most like it. A record is a line with several values, or a
  // short text as a whole.
  {const labels=[...text.matchAll(/\[([A-Z]+)_(?:IP)?\d{3,}\]/g)].map(m=>[m.index,m[1]==='FIREWALL'?'HOST':m[1]]),ends=[...text.matchAll(/[\r\n\u2028]+|$/g)].map(m=>m.index),lineOf=at=>{let l=0,h=ends.length;while(l<h){const m=(l+h)>>1;if(ends[m]<at)l=m+1;else h=m}return l},rows=new Map(),seen=new Set();
   if(labels.length){
    for(const f of named){if(seen.has(f.start)||f.inner)continue;seen.add(f.start);const k=lineOf(f.start);(rows.get(k)||rows.set(k,[]).get(k)).push(f)}
    const whole=ends.length<=40&&[...rows.values()].filter(r=>r.length>2).length<2,groups=whole?[[...rows.values()].flat()]:[...rows.values()].filter(r=>r.length>2);
    for(const g of groups){
     if(!g.length)continue;const k=whole?-1:lineOf(g[0].start),types=new Set(labels.filter(([at])=>whole||lineOf(at)===k).map(x=>x[1]));if(!types.size)continue;
     for(const f of Slots.missing(g,types))if(!fact(f.start))add('medium',f.type==='HOST'?'Possible device name':/^\d+$/.test(text.slice(f.start,f.end))?'Possible account number':'Possible account name',f.start,f.end);
    }
   }}
  // Windows DNS writes a name as (6)portal(5)maple(2)nl(0).
  each('high','Domain name',/\(\d{1,2}\)([a-z\d-]{2,63})(?=\(\d{1,2}\)[a-z]{2,}\(0\))/gi,v=>!/^(?:microsoft|windows|windowsupdate|google|office|live|akamai|digicert)$/i.test(v));
  // {"[HOST_001]":"ok","copper-belt":"timeout"}: the other names in a list of machines.
  if(/"\[HOST_\d+\]"\s*:/.test(text))for(const o of text.matchAll(/\{([^{}]{0,4000}?"\[HOST_\d+\]"\s*:[^{}]{0,4000})\}/g))for(const x of o[1].matchAll(/"([A-Za-z][\w.-]{2,40})"\s*:/g))if(!Roles.field(x[1])&&!Lexicon.certain(x[1])&&!Roles.file(x[1])&&(Slots.kind(x[1])||/[-_\d]/.test(x[1])||Roles.theme(x[1])))add('medium','Possible device name',o.index+1+x.index+1,o.index+1+x.index+1+x[1].length);
  for(const h of Positions.hints(text))if(/^\d+$/.test(text.slice(h.start,h.end))||Slots.kind(text.slice(h.start,h.end)))add('medium',h.type==='USER'?'Possible account name':'Possible device name',h.start,h.end);

  // A form that somebody made up for a machine or an account, wherever it stands.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&-])[A-Za-z][\w-]*(?:\.\d{2,3}[\w-]*)?(?![\w@\\(-]|\.\w|\s?=(?!=)|["']\s*:)/g))if(/\d/.test(m[0])&&!/^[A-Z\d]+_(?:IP)?\d{3,}$/.test(m[0])&&Roles.formed(m[0])&&!fact(m.index)&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium','Possible device name',m.index,m.index+m[0].length);
  // Joined to a masked value: x@[HOST_001], [DOMAIN_001]\\x, x.[DOMAIN_001].
  for(const m of text.matchAll(/(?<![\w.@\\/-])([A-Za-z\d][\w.$-]{1,40})(?=@\[(?:HOST|DOMAIN|IP)_)|\[DOMAIN_\d+\]\\{1,2}([A-Za-z\d][\w.$-]{1,40})(?![\w\\])|(?<![\w.@\\/-])([A-Za-z\d][\w-]{1,40})(?=\.\[DOMAIN_)|(?<![\w.@\\/-])([A-Za-z][\w-]{2,40})(?= ?\(\[(?:IP|MAC)_)/g)){const v=m[1]||m[2]||m[3]||m[4];if(m[4]&&(Lexicon.certain(v)||Roles.field(v)||Roles.term(v)||Products.known(v)||Roles.port(v)))continue;if(!/^(?:www|mail|smtp|imap|ftp|api|cdn|static|autodiscover|login|sso|ns\d?|mx\d?|info|noreply|no-reply|admin|root|sha256|v?\d+)$/i.test(v)&&!IdentityRules.genericUser(v))add('medium',m[3]||m[4]?'Possible device name':'Possible account name',m.index+m[0].length-v.length,m.index+m[0].length)}
  // What `last`, `who` and `quser` print: an account and its terminal.
  for(const m of text.matchAll(/(?<![\w.@\\/-])([A-Za-z\d][\w.-]{1,40})(?= +(?:pts\/\d|tty\d|rdp-tcp#\d|ica-tcp#\d|console\b))/g))if(!Lexicon.certain(m[1])&&!/^\d{1,4}$/.test(m[1]))add('medium',/^\d+$/.test(m[1])?'Possible account number':'Possible account name',m.index,m.index+m[1].length);
  // An adjective and a thing, joined as people and systems do it to get a name: rusty-anvil.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=-])(?:[a-z]{3,}(?:[-_][a-z]{3,}){1,2}|[A-Z][a-z]{2,}[A-Z][a-z]{2,})\d{0,4}(?![\w@\\(-]|\.\w|\s?=(?!=)|["']\s*:)/g))if(MadeUpPairs.has(m[0])&&!fact(m.index)&&!Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))add('medium','Possible device name',m.index,m.index+m[0].length);
  // A given name with a capital in front of another word with one.
  for(const m of text.matchAll(/(?<![\p{L}\d_.@\\/-])(\p{Lu}\p{Ll}{2,14})(?:-\p{Lu}\p{Ll}+)? (?:(?:van|de|der|den|ter|ten|el|al|von|la|le|di|da|dos) ){0,3}\p{Lu}\p{Ll}[\p{L}'\u2019-]+(?![\p{L}\d_@\\/]|\.\w)/gu))if(GivenNames.has(m[1].toLowerCase())&&!fact(m.index)&&!Lexicon.certain(m[1])&&!m[0].split(' ').slice(1).every(w=>Lexicon.certain(w)||Products.certain(w)||Terms.strong(w.toLowerCase())))add('medium','Possible person name',m.index,m.index+m[0].length);
  // What stands in the place of an account or a machine, next to the values that were masked.
  {const spans=[...text.matchAll(/\[([A-Z0-9]+?)_(?:IP)?\d{3,}\]/g)].map(m=>({start:m.index,end:m.index+m[0].length,type:/^NET\d/.test(m[1])?'IP':m[1]}));
   for(const f of Slots.find(text,spans))if(f.sure||!fact(f.start))add('medium',f.type==='HOST'?'Possible device name':/^\d+$/.test(text.slice(f.start,f.end))?'Possible account number':'Possible account name',f.start,f.end)}

  // A cue word followed by something that is not an ordinary word.
  const unknown=v=>v.length>2&&!Products.known(v)&&!Roles.fixed(v)&&!Roles.port(v)&&!/\.(?:exe|dll|sys|service|socket|sh|ps1|py|js)$/i.test(v)&&/[a-z]/i.test(v)&&!Lexicon.known(v)&&!v.split(/[-_.]/).every(p=>!p||/^\d+$/.test(p)||codes.test(p)||Lexicon.known(p));
  each('high','Account after a cue word',/\b(?:account|gebruiker|user(?:name)?|login|inlog|owner|eigenaar|sudo:|for user|logname)[ \t]*[:=]?[ \t]+["']?([A-Za-z][\w.-]*[\w$])(?!\S*[=(\\\[])/gi,(v,m)=>unknown(v)&&!(/^[A-Z_]{3,}$/.test(v)&&/^[A-Z]{3}/.test(m[0])));
  each('medium','Device after a cue word',/\b(?:host|server|laptop|werkstation|workstation|computer|machine|toestel|systeem|device|vm|processing|towards|richting|isolated|ge[ïi]soleerd)[ \t]*[:=(]{0,2}[ \t]*["']?([A-Za-z][\w.-]*\w)(?!\S*[=(\\\[])/gi,unknown);
  // Identity fields in JSON and key=value text whose value is still readable.
  each('high','Readable identity field',/["']?\b(?!(?:file|process|event|rule|policy|service|app|application|product|module|method|function|operation|task|schema|field|param|class|image|alert|signature|template|log|feature|resource_?group|display|activity|region|zone|workload|provider|os|agent_?type|user_?agent|user_?type|client_?app|device_?type|host_?type)\w*["']?[ \t]*[:=])(?:\w*(?:user|account|owner|caller|hostname|host|computer|machine|devicename|customer|klant|tenant|company|bedrijf|person|bucket|dnsdomain|upnsuffix|ntdomain|city|stad)(?:_?name)?|vm|creds?|contact|melder|aanvrager)["']?[ \t]*[:=][ \t]*["']?([A-Za-z\u00c0-\u024f][^"',;|\r\n\t{}\[\]=]{1,60})(?=["',;|\r\n\t}]|$|\s+\w+=)/gi,v=>!/^(?:true|false|null|none|unknown|n\/a|success\w*|failed|failure|local\w*|remote\w*)$/i.test(v.trim())&&v.trim().split(/\s+/).some(unknown));

  // Names in sentences: after a greeting, in message headers, or unknown capitalised words.
  each('medium','Possible person name',/^(?:beste|hoi|hallo|dag|hi|hello|dear|geachte(?: heer| mevrouw|\/mevrouw| heer\/mevrouw)*)[ \t]+(\p{Lu}[\p{L}'-]+|(?:van|de|der|den|ter|ten|el|al)\b[^,\r\n\u2028]{2,40})/gimu,v=>!/^(?:heer|mevrouw)/i.test(v)&&(!Lexicon.known(v)||Lexicon.name(v)));
  each('medium','Possible person name',/^(?:from|to|cc|van|aan|caller|opened by|assigned to|requested for|toegewezen aan|aanvrager|melder|contactpersoon)[ \t]*:[ \t]*["']?(\p{Lu}[^<"'\[\r\n]{2,60}?)(?=["']?\s*(?:<|\[|$))/gimu,v=>v.split(/[ ,]+/).some(w=>/^\p{Lu}/u.test(w)&&!Lexicon.known(w)));
  for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   if(row[0].length>4000)continue;
   const words=row[0].match(/(?<![\w[=:"./\\-])[a-zà-ÿ]{2,}(?![\w\]=:"/\\-])/g)||[];
   if(words.length<3||(row[0].match(/[={}"|]/g)||[]).length>words.length/2)continue;
   for(const m of row[0].matchAll(/(?<![\p{L}\d_[\\/.@'-])\p{Lu}\p{Ll}[\p{L}'-]*(?:[ ](?:(?:van|de|der|den|ter|ten|el|al|von|la|le)[ ]){0,2}\p{Lu}[\p{L}'.-]+){0,3}(?![\p{L}\d_\\/@]|\.\w)/gu)){
    const list=m[0].split(' ').filter(w=>/^\p{Lu}/u.test(w)),odd=list.filter(w=>!w.replace(/\.$/,'').split(/-|(?<=[a-z])(?=[A-Z])/).every(p=>Lexicon.known(p)||Terms.strong(p.toLowerCase())||/^[A-Z]{2,4}$/.test(p)));
    if(!odd.length||odd.every(w=>Products.known(w)||Roles.identity(w.toLowerCase()))||/^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/.test(m[0])&&/^ {1,2}\d/.test(row[0].slice(m.index+m[0].length))||Roles.object(m[0]))continue;
    // "policy Audio-Hoog", "map Brief-Neutraal loaded": the word in front says what it is.
    if(!/ /.test(m[0])&&Roles.labelled(row[0].slice(Math.max(0,m.index-48),m.index),row[0].slice(m.index+m[0].length,m.index+m[0].length+24)))continue;
    // BriefpapierGroen, Pitot tube: templates and methods are written like this, people are not.
    if(Terms.invention(m[0].split(' ')[0],row[0].slice(m.index+m[0].split(' ')[0].length,m.index+m[0].length+24))||/^\p{Lu}\p{Ll}+(?:-?\p{Lu}\p{Ll}+)+$/u.test(m[0])&&!/^(?:Mc|Mac|De|Van|Le|La|Di)\p{Lu}/u.test(m[0])&&!m[0].split(/-|(?<=\p{Ll})(?=\p{Lu})/u).some(p=>Lexicon.name(p)||Surnames.has(p.toLowerCase())))continue;
    const before=row[0].slice(0,m.index),opening=!before.trim()||/[.!?:\])-]\s*$/.test(before);
    // One unknown word at the start of a sentence is usually just a verb or noun.
    if(list.length===1&&opening&&!Lexicon.name(list[0]))continue;
    add('medium','Possible name',row.index+m.index,row.index+m.index+m[0].length);
   }
  }
  // Long random strings next to a word for a key.
  each('medium','Random-looking value',/\b(?:key|token|secret|sig|signature|credential|sleutel)\w*["']?\s*[:=]\s*["']?([A-Za-z0-9+/_-]{20,200}={0,2})(?![\w+/=-])/gi,v=>!/^[\da-f-]+$/i.test(v)&&entropy(v)>=3.9);

  // Keep the strongest warning for each place.
  const rank={critical:0,high:1,medium:2};out.sort((a,b)=>rank[a.level]-rank[b.level]||a.start-b.start);
  const taken=[],final=[];
  const free=(a,b)=>{let l=0,h=taken.length;while(l<h){const m=(l+h)>>1;if(taken[m][1]<=a)l=m+1;else h=m}if(l<taken.length&&taken[l][0]<b)return false;taken.splice(l,0,[a,b]);return true};
  for(const f of out)if(free(f.start,f.end))final.push(f);
  return final.sort((a,b)=>a.start-b.start);
 }
 return {scan,shaped};
})();
