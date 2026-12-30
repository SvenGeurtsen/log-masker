
// Field knowledge per log source. A named field beats any model prediction, so
// these matches are recorded first and carry the source that supplied them.
const SourceRules=(()=>{
 const ip=AddressPolicy;
 const names={
  USER:`targetusername subjectusername samaccountname accountname initiatingprocessaccountname requestaccountname username useraccount
   suser duser srcuser dstuser sourceusername destinationusername usrname login loginname logonname logonaccount calleruser clientuser
   gebruiker gebruikersnaam aanmeldnaam inlognaam actoruser user.name winlog.eventdata.targetusername winlog.eventdata.subjectusername
   acct auid_name userprincipalname accountupn initiatingprocessaccountupn upn useridentity useremail targetaccount userid initiatedbyuser compromisedentity unauthuser remoteuser privuser caller`,
  HOST:`workstationname workstation sourceworkstation computer computername callercomputername shost dhost dvchost sourcehostname
   destinationhostname srcname dstname srchost dsthost hostname host.name host.hostname remotedevicename machinename clientname
   werkstation computernaam apparaatnaam server targetserver targetservername endpointname agenthostname devicehostname observer.name
   winlog.computername devicedisplayname remotehostname nethostname machinednsname dnshostname configurationitem useraccountdevice
   callermachine workstationid`,
  DOMAIN:`targetdomainname subjectdomainname accountdomain initiatingprocessaccountdomain sntdom dntdom userdomain domainname ntdomain
   user.domain host.domain domein suppliedrealmname upnsuffix dnsdomain ntdomain netbiosdomain logondomain`,
  PERSON:`userdisplayname accountdisplayname targetdisplayname fullname volledigenaam contactpersoon medewerker manager
   initiatingprocessaccountdisplayname`,
  LOCATION:'city stad woonplaats vestiging clientlocation',
  ORG:'klant klantnaam organisatie bedrijf bedrijfsnaam companyname tenantdisplayname customername'
 };
 const types=new Map(Object.entries(names).flatMap(([t,s])=>s.trim().split(/\s+/).map(k=>[k,t])));
 const plain=k=>k.toLowerCase().replace(/[^a-z0-9.]/g,'');
 function typeFor(key){
  // "DeviceName" is an endpoint in Defender. "device_name" is a firewall in PAN-OS.
  if(/^(?:Remote|Target)?DeviceName$/.test(key.trim()))return 'HOST';
  const k=plain(key);
  return types.get(k)||(k.includes('.')?types.get(k.split('.').slice(-2).join('.')):null)||null;
 }
 const empty=/^(?:-|--|n\/?a|null|none|unknown|onbekend|true|false|%%\d+|0x[\da-f]+|\*|\(null\)|\[.*\]|<[^>]*>)$/i;
 const system=/^(?:(?:NT AUTHORITY|NT SERVICE|BUILTIN|Window Manager|Font Driver Host)(?:\\.*)?|DWM-\d+|UMFD-\d+)$/i;

 // Fields that describe the event itself. Models tend to read these as names.
 const technicalKey=/^(?:event(?:type|name|source|category|action|id)?|operation|action(?:type)?|category|type|subtype|kind|provider|service(?:name)?|signature(?:_id)?|rule(?:_?id|_?name)?|severity|level|status|result|outcome|reason|protocol|app(?:lication|displayname|name)?|user_?agent|exe|process_?name|file_?name|terminal)$/i;
 // Sorted ranges with a quick test for a position.
 function ranges(){
  const list=[];let sorted=true;
  return {add(a,b){list.push([a,b]);sorted=false},has(at){
   if(!sorted){list.sort((a,b)=>a[0]-b[0]);sorted=true}
   let l=0,h=list.length;while(l<h){const m=(l+h)>>1;if(list[m][0]<=at)l=m+1;else h=m}
   for(let i=l-1;i>=0&&i>l-8;i--)if(list[i][1]>at)return true;
   return false;
  }};
 }
 function each(text,known,emit,protect,event){
  // Facts about the event. A name found by its form alone never overrules one.
  const facts=ranges(),technical=(a,b)=>{facts.add(a,b);event(a,b)};
  const put=(type,start,end,field,extra)=>emit({type,start,end,field,sure:true,...extra});
  function value(type,start,raw,field){
   const v=raw.trim();start+=raw.indexOf(v);
   if(!v||v.length>200||empty.test(v))return;
   if(system.test(v)||(['USER','PERSON'].includes(type)&&IdentityRules.genericUser(v))){protect(start,start+v.length);return}
   if(/^S-1-\d/.test(v)||/^[\da-f]{8}-[\da-f]{4}-/i.test(v))return;
   if(/^[^\s@\\]+@[^\s@\\]+\.[^\s@\\]+$/.test(v))return put('EMAIL',start,start+v.length,field);
   // "Mila Bos (mbos)" and "Mila Bos (mbos@maple.example)" hold two values.
   const both=type==='PERSON'&&/^([^()<>[\]]{2,80}?)\s*[(<[]\s*([^\s()<>[\]]{2,120})\s*[)>\]]$/.exec(v);
   if(both){value('PERSON',start,both[1],field);return value('USER',start+v.lastIndexOf(both[2]),both[2],field)}
   // An "account" can be a customer.
   if(type==='USER'&&/\s(?:B\.?V\.?|N\.?V\.?|LLC|Ltd\.?|Inc\.?|GmbH|PLC|Stichting|Group|Groep|Holding)$/.test(v))type='ORG';
   if(type==='USER'){
    const du=/^([^\\/\s]+)(\\+)([^\\]+)$/.exec(v);
    if(du){value('DOMAIN',start,du[1],field);return value('USER',start+du[1].length+du[2].length,du[3],field)}
   }
   if(type==='HOST'){
    const host=/^(?:tcp:|\\\\+)?([^\s:,\\/()\]]+)/i.exec(v);
    if(!host)return;
    start+=host[0].length-host[1].length;
    // ip-10-0-0-1 is the address itself, so it gets the label of that address.
    const own=/^ip-(\d{1,3}(?:-\d{1,3}){3})$/i.exec(host[1]),address=own&&ip.parse(own[1].replace(/-/g,'.'));
    if(address)return put(address.type,start,start+host[1].length,field,address);
    if(ip.parse(host[1])||/^\d+$/.test(host[1])||/^localhost$/i.test(host[1]))return;
    return put('HOST',start,start+host[1].length,field);
   }
   // A column for employees can hold their numbers.
   if(type==='PERSON'&&/^\d{4,9}$/.test(v)&&!Numbers.date(v)&&Roles.field(field)?.type==='USER')type='USER';
   if(ip.parse(v)||(type!=='USER'&&!/\p{L}/u.test(v)))return;
   put(type,start,start+v.length,field);
  }
  const at=(m,i)=>m.index+m[0].length-m[i].length;
  // A field whose name tells the role of its value, without being in the lists above.
  const open=/^(?:path|pad|url|uri|command|cmd|line|message|msg|melding|bericht|description|omschrijving|detail|details|text|tekst|query|note|comment|opmerking|title|titel|onderwerp|reason|reden|raw|body|content|data|arguments|args|statement|output|input|log|value|waarde|file|filename|bestand|document|folder|map|share|link|address|adres)$/;
  function judge(key,start,raw,{loose=false,inner='',number=false,owner=''}={}){
   // The object around a general name such as alias decides, and it is visited on its own.
   let role=Roles.about(key),v=raw.trim();if(role?.neutral||owner&&role?.guess)role=null;start+=raw.indexOf(v);
   if(!v||empty.test(v)||number&&!role?.type)return;
   // An unknown field with a value that only fits a machine or an account.
   if(!role){
    const kind=!inner&&/^[\w$.-]+$/.test(v)&&(!Roles.object(v)||Roles.odd(v)||Roles.asset(v)||Roles.formed(v))&&!Roles.port(v)&&(DeviceNames.kind(v)||(Roles.odd(v)||Roles.madeUp(v)||Roles.asset(v))&&(Roles.accountLike(v)||v.includes('_')?'account':'host'));
    if(kind)value(kind==='host'?'HOST':'USER',start,v,key);return;
   }
   // The vendor of a product is public, the one who repairs the lift is not.
   if(role.technical&&/^(?:vendor|supplier|merchant|counterparty|carrier|vervoerder)$/i.test(key)&&/^\p{Lu}[\p{L}'\u2019&.-]*(?: (?:\p{Lu}[\p{L}'\u2019.-]*|&|en|and|van|de|der|den|of|the)){1,5}$/u.test(v)&&!v.split(' ').some(w=>Products.known(w)||Products.certain(w))&&!/(?:Corporation|Networks|Software|Systems|Inc\.?)$/.test(v))return value('ORG',start,v,key);
   // A full name with a given name in front is a person in any field.
   if(role.technical&&!inner&&/^\p{Lu}\p{Ll}+(?:-\p{Lu}\p{Ll}+)? (?:(?:van|de|der|den|ter|ten|el|al|von|la|le|di|da|dos) ){0,3}\p{Lu}[\p{L}'\u2019-]+$/u.test(v)&&(w=>(Lexicon.name(w)||GivenNames.has(w.toLowerCase()))&&!Lexicon.certain(w))(v.split(/[ -]/)[0])&&(l=>Surnames.has(l.toLowerCase())||!Lexicon.known(l)&&!Terms.strong(l.toLowerCase())&&!Products.known(l))(v.split(' ').at(-1)))return value('PERSON',start,v,key);
   // An account prefix says more than the name of the field.
   if(role.technical&&/^(?:svc|adm|sa)[_-][a-z][\w.-]+$/i.test(v)&&DeviceNames.kind(v)==='account')return value('USER',start,v,key);
   // A room or a thing in a building keeps the form of its name, unless the field numbers a
   // product, a version or a document.
   if(role.technical&&!inner&&(Roles.sited(v)||Roles.room(v))&&!/^(?:version|versie|firmware|model|build|release|revision|product|produkt|sku|part|onderdeel|artikel|article|code|error|serial|batch|lot|rule|policy|template|sjabloon|form|formulier|ticket|case|key|order|job|task|taak|queue|metric|module|script|file|bestand|event|message|type|category|categorie|status|state|test|profile|profiel|service|dienst|table|tabel|report|rapport|document|group|groep|punt|meetpunt|point|recept|receptuur|assay|bepaling|regeling|formulier|shell|program|programma|process|proces|command|method|methode)$/.test(Roles.split(key).filter(x=>!/^(?:id|name|naam|nr|number|nummer)$/.test(x)).at(-1)||''))return value('HOST',start,v,key);
   if(role.technical){if(!/\s/.test(v)&&!open.test(Roles.split(key).at(-1))&&!inner&&v.length<80)technical(start,start+v.length);return}
   const {type,strong,soft,guess}=role;
   if(number&&type!=='USER'&&type!=='ORG')return;
   // The field may be about a person. A long number, an address or the form of a name decides.
   if(guess){
    if(/^\p{Lu}\p{Ll}[\p{L}'\u2019-]*(?: (?:van|de|der|den|ter|ten|el|al|von|la|di|da|dos)){0,3}(?: \p{Lu}[\p{L}'\u2019-]+){1,2}$/u.test(v)&&!number)return people(start,v,key,loose);
    if(/^\d{5,9}$/.test(v)){if(!/^(?:19|20)\d\d(?:[01]\d[0-3]\d)?$/.test(v))value('USER',start,v,key)}
    else if(!number&&/^[\w.@\\$-]+$/.test(v)&&!/^\p{Lu}\p{Ll}+$/u.test(v)&&Roles.nameLike(v)&&!Roles.file(v)&&!Roles.term(v)&&!Roles.port(v)&&!Products.known(v)&&(!Roles.settled(v)||Roles.foreign(v)&&/\d/.test(v)))people(start,v,key,loose);
    return;
   }
   // Accounts can be numbers. A short one needs a field that says it is an account.
   if(type==='USER'&&/^\d{4,12}$/.test(v)){const w=Roles.split(key);if(!w.some(x=>/^(?:uid|gid|count|aantal|total)$/.test(x))&&(v.length>4||w.some(x=>/^(?:account|gebruiker|medewerker|employee|caller|beller|subscriber|abonnee|extension|toestelnummer)$/.test(x)))&&!/^(?:19|20)\d\d(?:[01]\d[0-3]\d)?$/.test(v))value('USER',start,v,key);return}
   if(number)return;
   if(type==='USER'||type==='PERSON')return people(start,v,key,loose);
   if(type==='HOST'){
    const m=/^[^\s,;()[\]]+/.exec(v);if(!m||!loose&&m[0].length<v.length&&!/^\s*[(,;[]/.test(v.slice(m[0].length)))return;
    const name=m[0].replace(/:\d{1,5}$/,'').replace(/[.:]+$/,'');
    // Without a closing mark the rest may be a sentence or a full name.
    if(loose&&m[0].length<v.length&&!/\d|-/.test(name)&&!/^\s*[([]/.test(v.slice(m[0].length)))return;
    if(machine(name,strong,soft))value('HOST',start,name,key);return;
   }
   if(type==='DOMAIN'){if(/^[\w.-]{2,253}$/.test(v)&&!/^[\d.]+$/.test(v)&&!Lexicon.certain(v)&&(/^[A-Z][A-Z\d-]+$/.test(v)||DomainNames.real(v)))value('DOMAIN',start,v,key);return}
   if(type==='ORG'&&/\p{L}{2}/u.test(v)&&!/^[\w-]*\d[\w-]*$/.test(v)&&v.length<60&&!v.split(/\s+/).every(w=>Lexicon.certain(w)))value('ORG',start,v,key);
  }
  // The name of a machine: any name in a field for machines, otherwise a form that can
  // only be a name and does not end on a word for a rule, a job or a release.
  function machine(v,strong,soft){
   if(v.length<2||/^[\d.,:%+-]+$/.test(v)||/[\/\\=<>{}"]/.test(v)||/^[\da-f-]{24,}$/i.test(v)||Lexicon.certain(v)||/^(?:ok|okay|okee|nok|fail|failed|pass|passed|timeout|timed-out|up|down|ready|idle|busy|online|offline|unreachable|reachable|healthy|unhealthy|degraded|skipped|warn|warning|error|fout|gereed|bezet|vrij|open|closed|dicht|storing|localhost|any|all|self|other|yes|no|mobile|tablet|phone|browser|unmanaged|managed|multiple|various)$/i.test(v))return false;
   if(Roles.port(v)||Products.certain(v)||strong&&Products.known(v)&&/^[A-Z]+-?\d+$/.test(v)&&/^(?:ORA|MSB|NU|AADSTS|ERR|KB|CVE|CRC)/.test(v))return false;
   // No machine is called nightly-merge.log. A collector or a sensor can be a program, which
   // has a name of technical words.
   if(Roles.file(v)&&!DomainNames.real(v)||soft&&(Roles.term(v)||Roles.fixed(v)&&!Roles.foreign(v))&&!Roles.asset(v)&&!Roles.formed(v)&&Slots.thingLike(v)<3&&!(strong&&/^[A-Z]{3,8}-?\d{2,5}$/.test(v)&&!Products.known(v)))return false;
   // A screen can be a page of a program: INVOICE.overview, debtor_card.
   if(soft&&/[._]/.test(v)&&!DeviceNames.kind(v)&&!Slots.kind(v)&&!DomainNames.real(v))return false;
   if(!strong&&v.includes('_')&&DeviceNames.kind(v)!=='host'&&!/^[A-Z][A-Z\d]*(?:_[A-Z\d]+)*[-_]\d{1,3}$/.test(v))return false;
   // DoorController, invoice-api: a part of a program sends or receives as well.
   if(!strong&&(/^[A-Z][a-z]+(?:[A-Z][a-z]+)+$/.test(v)||/[-_.](?:api|app|service|svc|daemon|agent|engine|worker|scheduler|client|plugin|module|job|calculator|sync|importer|exporter|listener|consumer|producer|handler)$/.test(v)))return false;
   // "via", "target" and "unit" hold a rule or a group as often. The form of a name decides.
   return strong?!/^\d+$/.test(v):Roles.nameLike(v)&&!Roles.settled(v)&&!Roles.term(v)&&(/\d/.test(v)||!/[-_.]/.test(v)||!!DeviceNames.kind(v)||!!Slots.kind(v)||v.includes('.')&&DomainNames.real(v));
  }
  // A field for a person holds an account, a full name, or both: "Mila Bos (mbos)".
  function people(start,v,key,loose){
   const both=/^(\p{Lu}[^()<>\[\]]{2,60}?)\s*[(<\[]([\w.\\$-]{2,64})[)>\]]$/u.exec(v);
   if(both){value('PERSON',start,both[1],key);value('USER',start+v.lastIndexOf(both[2]),both[2],key);return}
   if(/^\p{Lu}[\p{L}'’.-]*(?: (?:(?:van|de|der|den|het|ter|ten|te|el|al|von|la|le|di|da) ){0,3}\p{Lu}[\p{L}'’.-]*){1,3}$/u.test(v)){if(!v.split(' ').some(w=>/^(?:team|afdeling|department|group|groep|desk|support|helpdesk|servicedesk|service|system|systeem|corporation|foundation|software|authority)$/i.test(w)||Products.certain(w)))value('PERSON',start,v,key);return}
   let name=v;if(/\s/.test(v)){if(!loose)return;name=/^\S+/.exec(v)[0].replace(/[,.:]$/,'');if(!Roles.nameLike(name)||/^\p{Lu}\p{Ll}+$/u.test(name))return}
   // A job or a rule can start something too: triggered_by=nightly-sync.
   // With a word that belongs to no vocabulary and a number it is an account: job-velvet-25.
   const act=Roles.field(key),own=act?.type==='USER'&&act.strong&&!/(?:trigger|start|run|ran|execut|invok|call|launch|schedul|creat|gestart|draai|uitgevoerd|aangemaakt|gemaakt|build|built|deploy)/i.test(key)&&/^(?!(?:job|jobs|task|cron|batch|nightly|daily|weekly|auto|rule|pol|cfg|api|pre|post|pipeline|workflow|script|flow|sync|event|timer|queue|build|deploy|test|ci|cd|git|sql|db|web|http)[-_.])[a-z]{2,5}[-_.][a-z\d]{3,}$/.test(name);
   if(!own&&!Roles.login(key)&&(Roles.settled(name)&&/[-_.]/.test(name)&&!(Roles.foreign(name)&&/\d/.test(name)&&!Products.known(name))||Roles.term(name)&&/[-_.]/.test(name)&&!/^(?:svc|sa|adm|admin|srv)[-_.]/i.test(name))||Roles.file(name)&&!Surnames.personal(name))return;
   if(name.length<2||/^[\d.,:%+-]+$/.test(name)||/[\/=<>{}"]/.test(name)||Lexicon.certain(name)&&!Lexicon.name(name)&&!(Roles.field(key)?.strong&&name===v&&/^(?:[a-z]{3}|[A-Z]{3,4})$/.test(name)&&!/^(?:any|all|yes|no|not|new|old|off|on|none|null|auto|self|cron|root|sys|the|and|for|nee|ja|oud|geen|elk|n\/a|tbd|tba|bot|api|app|web|ftp|ssh|dns|vpn|sql|job|run|end|ok|set|get|add|low|high|open|done|test|user|host)$/i.test(name))||/^[\da-f-]{24,}$/i.test(name)||/^(?:cron|scheduler|automatic|automatisch|manual|handmatig|auto|self|any|all|yes|no|ja|nee)$/i.test(name))return;
   value('USER',start,name,key);
  }
  // {"larkspur":"ok","copper-7":"timeout"}: the outcome per machine. The names of the fields are
  // the machines, when several of them have the form of one and none is a word for a part.
  if(/"\s*:\s*"/.test(text))for(const o of text.matchAll(/\{\s*(?:"[\w.-]{3,40}"\s*:\s*(?:"[^"\\\r\n]{1,24}"|\d{1,6}|true|false)\s*,?\s*){2,60}\}/g)){
   const list=[...o[0].matchAll(/"([\w.-]{3,40})"\s*:\s*(?:"([^"\\\r\n]{1,24})"|\d{1,6}|true|false)/g)],outcome=/^(?:ok|nok|fail(?:ed)?|pass(?:ed)?|up|down|time-?out|unreachable|reachable|online|offline|healthy|unhealthy|degraded|skipped|ready|busy|idle|gereed|fout|storing|bereikbaar|onbereikbaar|error|warn(?:ing)?)$/i;
   if(list.filter(x=>outcome.test(x[2]||'')).length<list.length/2)continue;
   const like=v=>!Roles.field(v)&&!Roles.file(v)&&!Products.known(v)&&!Terms.strong(v.toLowerCase())&&(Roles.formed(v)||Roles.asset(v)||DeviceNames.kind(v)==='host'||/^(?:code|made|theme|pair)$/.test(Slots.kind(v))),names=list.filter(x=>like(x[1])||/^[A-Z]{2,4}\d{3,5}$/.test(x[1])||Slots.thingLike(x[1])>1);
   if(names.length*2>list.length)for(const x of list)if(!Roles.field(x[1])?.technical)put('HOST',o.index+x.index+1,o.index+x.index+1+x[1].length,'Outcome per machine');
  }
  // Who joined and left a group: "added":["kvermond","704188"].
  if(/"(?:added|removed|toegevoegd|verwijderd|members|leden)"\s*:\s*\[/i.test(text)&&/"(?:group|groep|role|rol|team|mailing_?list|distributielijst)(?:_?name|naam)?"\s*:|"(?:GRP|GG|DL|SG|ROLE)[-_]/i.test(text))for(const o of text.matchAll(/"(?:added|removed|toegevoegd|verwijderd|members|leden)"\s*:\s*\[([^\[\]{}]{1,4000})\]/gi))for(const x of o[1].matchAll(/"([\w.@$-]{2,64})"/g)){const v=x[1];if(!Roles.file(v)&&!Lexicon.certain(v)&&!/^(?:GRP|GG|DL|SG|ROLE|APP)[-_]/i.test(v))value('USER',o.index+o[0].length-1-o[1].length+x.index+1,v,'Member of a group')}
  const plausible=(type,v)=>type==='HOST'?machine((/^\s*([^\s,;()[\]]+)/.exec(v)||[,''])[1],true):type==='USER'?/^\s*[\w.\\@$-]+\s*$/.test(v)&&!Lexicon.certain(v.trim()):v.trim().length>1&&!v.trim().split(/\s+/).every(w=>Lexicon.certain(w));

  for(const m of text.matchAll(/"([\w.-]{2,60})"\s*:\s*(?:"((?:[^"\\]|\\.)*)(?=")|(\d+))/g))
   if(technicalKey.test(m[1].split('.').at(-1))){const v=m[2]??m[3];if(v)technical(m.index+m[0].length-v.length,m.index+m[0].length)}
  // Windows event text, on separate lines or flattened by a SIEM.
  const label='(?:Account Name|Account Domain|Workstation Name|Source Workstation|Logon Account|Caller Computer Name|Supplied Realm Name|Computer Name|Client Name|Target Server Name|User Name|Computer|User|Accountnaam|Accountdomein|Werkstationnaam)';
  if(/\b(?:Account (?:Name|Domain)|Workstation|Logon Account|Computer|User|Accountnaam)\b[^\S\r\n]*:/.test(text))
   for(const m of text.matchAll(new RegExp('(?<![\\w"])('+label+'):[ \\t]+([^\\s:][^\\r\\n\\u2028]*?)(?=[ \\t]{2,}|[ \\t]+[A-Z][\\w/-]*(?: [A-Z][\\w/-]*){0,3}:|[ \\t]*(?:[\\r\\n\\u2028]|$))','g'))){
    const k=m[1],type=/User$|Account Name|Logon Account|Accountnaam|User Name/.test(k)?'USER':/Domain|Realm|domein/.test(k)?'DOMAIN':'HOST';
    if(type!=='HOST'||!/\s/.test(m[2]))value(type,at(m,2),m[2],k);
   }
  // Windows event XML.
  for(const m of text.matchAll(/<Data Name=["'](\w+)["']>([^<]*)(?=<\/Data>)/g)){
   protect(m.index,m.index+m[0].length-m[2].length);
   const t=typeFor(m[1]);if(t)value(t,at(m,2),m[2],m[1]);
  }
  for(const m of text.matchAll(/<Computer>([^<]*)(?=<\/Computer>)/g))value('HOST',at(m,1),m[1],'Computer');
  // JSON strings, also when the document is escaped inside another string.
  for(const re of [/"([\w.@ -]{2,80})"\s*:\s*"((?:[^"\\]|\\.)*)(?=")/g,/\\"([\w.@ -]{2,80})\\"\s*:\s*\\"([^"]*?)(?=\\")/g])
   for(const m of text.matchAll(re)){const t=typeFor(m[1]);if(t)value(t,at(m,2),m[2],m[1])}
  for(const m of text.matchAll(/"(deviceDetail|host|user|agent|observer|device|workstation|endpoint)"\s*:\s*\{(?=([^{}]*))/gi)){
   const kind=/^user$/i.test(m[1])?'USER':'HOST';
   for(const f of m[2].matchAll(/"(name|displayName|hostname|domain|full_name)"\s*:\s*"((?:[^"\\]|\\.)*)(?=")/g)){
    const t=f[1]==='domain'?'DOMAIN':f[1]==='full_name'||(kind==='USER'&&f[1]==='displayName')?'PERSON':kind;
    value(t,m.index+m[0].length+f.index+f[0].length-f[2].length,f[2],m[1]+'.'+f[1]);
   }
  }
  // key=value lines. CEF and LEEF values may contain spaces.
  for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   if(!row[0].includes('='))continue;
   const line=row[0],cef=/\b(?:CEF|LEEF):\d/.test(line);
   const re=cef?/(?<![\w.])([A-Za-z][\w.]{1,60})=([^=]*?)(?=\s+[\w.]+=|\s*$)/g:/(?<![\w.%&?/-])([A-Za-z][\w.]{1,60})=(?:"([^"]*)(?=")|([^\s"',;|&]+))/g;
   for(const m of line.matchAll(re)){
    const t=typeFor(m[1]),v=m[2]??m[3];
    if(t&&v&&!(t==='HOST'&&/^server$/i.test(m[1])&&/[/ ]/.test(v)))value(t,row.index+m.index+m[0].length-v.length,v,m[1]);
   }
   if(/(?:password|pwd|database|initial catalog|integrated security)\s*=/i.test(line)&&line.includes(';'))
    for(const m of line.matchAll(/(?<=^|[;"'\s])(Server|Data Source|Address|User Id|Uid)\s*=\s*([^;"']+)/gi))
     value(/^u/i.test(m[1])?'USER':'HOST',row.index+at(m,2),m[2],m[1]);
  }
  tables(text,value,protect,judge,technical);
  Fields.each(text,f=>{
   const known=typeFor(f.key);
   if(known&&!f.number){if(!f.loose||plausible(known,f.value)||/^s ?a ?m ?account|^user ?principal/i.test(f.key))value(known,f.start,f.loose&&known==='HOST'?/^\s*\S+/.exec(f.value)[0]:f.value,f.key);return}
   judge(f.key,f.start,f.value,f);
  });
  for(const m of text.matchAll(/\buid=([^,;"\\+<>=\r\n|\s]{2,40})(?=,\s*(?:ou|cn|dc|o)=)/gi))value('USER',at(m,1),m[1],'Directory name');
  // Directory names. The last DC part is usually a public suffix or "local".
  if(/\bDC=/i.test(text))for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   const line=row[0];
   if(!/\bDC=/i.test(line))continue;
   for(const m of line.matchAll(/(?<![\w])(CN|DC)=((?:\\.|[^,;"\\+<>=\r\n|])+)/gi)){
    const start=row.index+at(m,2),v=m[2],rest=line.slice(m.index+m[0].length,m.index+m[0].length+400);
    if(m[1].toUpperCase()==='DC'){
     if(/^\s*,\s*DC=/i.test(rest)||!/^(?:local|lan|intern|internal|corp|nl|be|de|com|net|org|eu|example)\s*$/i.test(v))value('DOMAIN',start,v,'DC');
    }else if(!/^(?:Users|Computers|Builtin|System|Configuration|Schema|Services|Sites|Managed Service Accounts|(?:Domain|Enterprise|Schema) (?:Admins|Users|Computers|Controllers)|Administrators|Remote Desktop Users|Everyone)$/i.test(v.trim()))
     value(/(?:OU|CN)=[^,]*(?:computer|server|workstation|domain controllers|laptop)/i.test(rest)?'HOST':'PERSON',start,v,'CN');
   }
  }
  // Unix authentication messages.
  for(const re of [
   /\b(?:Accepted|Failed) \S+ for (?:invalid user )?([\w.@$-]{1,64}) from /g,
   /\b(?:Invalid|Illegal) user ([\w.@$-]{1,64}) from /g,
   /\bsession (?:opened|closed) for user ([\w.@$-]{1,64})/g,
   /\b(?:Disconnected from|Connection closed by)(?: (?:authenticating|invalid))? user ([\w.@$-]{1,64}) /g,
   /\bsudo(?:\[\d+\])?:\s+([\w.@$-]{1,64})(?= : )/g,
   /\bsu(?:\[\d+\])?: \(to \S+\) ([\w.@$-]{1,64})/g,
   /\b(?:ALTER|CREATE|DROP) (?:ROLE|USER)(?: IF (?:NOT )?EXISTS)? ["'`]?([A-Za-z_][\w.$-]{1,62})/g,
    // Web server access log: client, identity, user, [date].
   /^\S+ \S+ ((?=\S*[A-Za-z])[\w.@\\-]{2,64}) \[(?=\d)[^\]\r\n]{0,24}\d:\d\d/gm,
   // Cisco ASA and FTD.
   /%(?:ASA|FTD)-\d-\d+:[^\r\n\u2028]*?\b[Uu]ser(?:name)?\s*[<'"=]\s*([^>'"\s,]+)/g,
   /%(?:ASA|FTD)-\d-\d+:[^\r\n\u2028]*?\((?:LOCAL|\w+)\\([^)\s]+)\)/g
  ])for(const m of text.matchAll(re)){const i=m.index+m[0].lastIndexOf(m[1]);value('USER',i,m[1],'Authentication message')}
  // Prose in tickets.
  for(const m of text.matchAll(/\b(?:[Aa]ccount|[Gg]ebruiker(?:saccount)?|[Uu]ser(?:name)?|[Ll]ogin) ([\w.-]{3,64})(?= (?:is|was|werd|wordt|has|heeft|kan|kon|could|cannot|got|logde|logged|failed)\b)/g))
   if(/[\d._-]/.test(m[1])||!IC.isWord(m[1].toLowerCase())&&m[1]===m[1].toLowerCase())value('USER',at(m,1),m[1],'Account in text');
  // Device names such as LT-SALES-12. Standards and advisories use the same shape.
  for(const m of text.matchAll(/(?<![\w.\/\\@-])(?=[A-Z0-9-]*\d)[A-Z]{2,}[A-Z0-9]*(?:-[A-Z0-9]{2,}){1,4}(?![\w-]|\.\w)/g))
   if(!/^(?:SHA|MD|AES|RSA|DES|HMAC|UTF|ISO|IEC|NEN|RFC|CVE|CWE|KB|MS\d|TLS|SSL|USB|HTTP|PAN|ASA|FTD|XDR|EDR|GPO|WIN|IPV|EVENT|ERROR|CODE|TA|COM|LPT|PORT|VLAN|ECDSA|ECDHE|DHE|TA\d|ID|NO|NR|COVID|WPA|HMACSHA|S|X)-/.test(m[0])&&!facts.has(m.index)&&!Roles.object(m[0])&&(DeviceNames.kind(m[0])==='host'||/^(?:[A-Z]{2,5}-)+(?:[A-Z]{1,4}\d{2,}|\d*[A-Z]\d[A-Z\d]*)$/.test(m[0])))value('HOST',m.index,m[0],'Device name');
  // GlobalProtect logs have a fixed column order.
  for(const row of text.matchAll(/^[^\r\n\u2028]*,GLOBALPROTECT,[^\r\n\u2028]*/gmi)){
   const cells=row[0].split(',');if(cells.length<15||cells[3].toUpperCase()!=='GLOBALPROTECT')continue;
   let p=row.index;cells.forEach((c,i)=>{const t={2:'SERIAL',12:'USER',14:'HOST'}[i];if(t==='SERIAL'){if(/^[\w-]{6,31}$/.test(c))put('SERIAL',p,p+c.length,'GlobalProtect')}else if(t)value(t,p,c,'GlobalProtect');p+=c.length+1});
  }
  // Hardware addresses without separators need a field or the Windows DHCP layout.
  for(const re of [/^\d{1,3},\d\d\/\d\d\/\d\d,[^\r\n\u2028]*?,([\dA-F]{12})(?=,)/gmi,/\b(?:\w*mac\w*|hwaddr|ether|bssid)["']?\s*[:=]\s*["']?([\da-f]{12})\b/gi])
   for(const m of text.matchAll(re))put('MAC',at(m,1),m.index+m[0].length,'Hardware address');
  // Twelve hexadecimal capitals with letters and digits, of a single device: 3C5282A1B07F.
  for(const m of text.matchAll(/(?<![\w.\/+-])(?=[\dA-F]*\d[\dA-F]*\d)(?=[\dA-F]*[A-F][\dA-F]*[A-F])[\dA-F][\dACE][\dA-F]{10}(?![\w\/+-]|\.\w)/g))if(/[02468ACE]/.test(m[0][1])&&!/(?:hash|sha\d*|md5|crc|digest|serial|sn|sum|print|version|build|token|trace|span|request|correlation|transaction|commit|session|ref|key|id)["']?\s*[:=#]?\s*["']?$/i.test(text.slice(Math.max(0,m.index-28),m.index)))put('MAC',m.index,m.index+12,'Hardware address');
  // Syslog sender: RFC 3164 with optional year, RFC 5424 and ISO timestamps.
  for(const m of text.matchAll(/^(?:<\d{1,3}>)?(?:1 )?(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d{1,2}(?: \d{4})? \d\d:\d\d:\d\d(?:\.\d+)?|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)) ([a-z0-9][\w.-]{0,252})(?= (?:: ?%|%[A-Z][A-Z\d_]*-\d-|[\w./()-]{1,48}(?:\[\d+\])?:|CEF:|LEEF:|(?<=^<\d{1,3}>1 \S+ \S+ )[\w./-]{1,48} (?:\d+|-) ))/gim))
   if(!/^(?:info|warn\w*|error|debug|trace|fatal|notice)$/i.test(m[1]))value('HOST',at(m,1),m[1],'Syslog sender');
  // The same with a date, a space and a time. A program with its process number behind the
  // name tells it apart from "2026-03-01 10:00:00 worker started".
  for(const m of text.matchAll(/^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?: ?(?:Z|[+-]\d\d:?\d\d))? ([A-Za-z][\w.-]{1,62})(?= [A-Za-z][\w./-]{0,47}\[\d+\]:)/gm))if(!Lexicon.certain(m[1])&&!Roles.fixed(m[1]))value('HOST',at(m,1),m[1],'Syslog sender');
  rewritten(text,known,put);
  // The word after a classic syslog time is the sender, whatever program follows.
  for(const m of text.matchAll(/^(?:<\d{1,3}>)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d{1,2} \d\d:\d\d:\d\d ([A-Za-z][\w.-]{1,62})(?= [\w%<[])/gm))if(!Lexicon.certain(m[1])&&!Products.known(m[1])&&!Roles.fixed(m[1])&&!Roles.thing(m[1]))value('HOST',at(m,1),m[1],'Syslog sender');
  // Cisco devices: optional sequence number, name, time, then %FACILITY-SEVERITY-CODE.
  for(const m of text.matchAll(/^(?:<\d{1,3}>)?(?:\d+: )?([A-Za-z][\w.-]{1,62})(?=: [*.]?(?:\w{3} {1,2}\d{1,2}|\d{4}-)[^%\r\n]{0,40}%[A-Z][A-Z\d_]*-\d-)/gm))value('HOST',at(m,1),m[1],'Syslog sender');
  // NetScaler: date, zone, name, packet engine. SonicWall: id=name sn=serial.
  for(const re of [/ \d\d:\d\d:\d\d GMT ([A-Za-z][\w.-]{1,62})(?= \d+-PPE-\d)|:\d\d:\d\d:\d\d GMT ([A-Za-z][\w.-]{1,62})(?= \d+-PPE-\d)/g,/(?<![\w.-])id=([A-Za-z][\w.-]{1,62})(?= sn=[\dA-F]{8,})/g])
   for(const m of text.matchAll(re)){const v=m[1]||m[2];value('HOST',m.index+m[0].length-v.length,v,'Appliance name')}
  // IIS and similar: date, time, name, address.
  for(const m of text.matchAll(/^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?Z? ([A-Za-z][\w.-]{1,62})(?= (?:\d{1,3}\.){3}\d{1,3}\b)/gm))if(Roles.nameLike(m[1])&&!Roles.fixed(m[1])&&!Roles.port(m[1]))value('HOST',at(m,1),m[1],'Name next to an address');
  SourceLayouts.each(text,value,put,protect,technical,facts.has);
 }

 // Delimited exports with a header row, including Dutch headers.
 function tables(text,value,protect,judge,technical){
  const extra={account:'USER',user:'USER',actor:'USER',host:'HOST',device:'HOST',domain:'DOMAIN',naam:'PERSON',plaats:'LOCATION',company:'ORG'};
  const split=(line,sep)=>{
   const out=[];
   for(let i=0;i<=line.length;){
    const q=line[i]==='"';let a=q?i+1:i,b;
    if(q){b=a;while(b<line.length&&!(line[b]==='"'&&line[b+1]!=='"'))b+=line[b]==='"'?2:1;i=b+1;if(i<line.length&&line[i]!==sep)return []}
    else{b=line.indexOf(sep,i);if(b<0)b=line.length;i=b}
    out.push([a,line.slice(a,b)]);i++;
   }
   return out;
  };
  // Cells between pipes may have one at both ends. Columns may be lined up with spaces.
  const cut=(line,sep)=>{
   if(sep==='  ')return [...line.matchAll(/\S+(?: \S+)*/g)].map(x=>[x.index,x[0]]);
   const row=split(line,sep);
   return sep==='|'&&/^\s*\|.*\|\s*$/.test(line)?row.slice(1,-1):row;
  };
  // A cell that spans lines: the table is read as a whole, and such a cell is a message.
  if(/"[^"]*[\r\n]/.test(text)){
   let names=[],types=[],lines=false;const cells=[];
   if(LogFormats.table(text,(r,c,a,b)=>{const v=text.slice(a,b);if(!r){names.push(v.trim());protect(a,b)}else if(/[\r\n]/.test(v))lines=true;else if(names[c]&&v)cells.push([c,a,v])})&&lines&&names.every(n=>/^[\p{L}_][\p{L}\d_ ./()#-]{0,47}$/u.test(n))){
    types=names.map(n=>typeFor(n)||extra[plain(n)]||null);
    for(const [c,a,v] of cells)if(types[c])value(types[c],a,v,names[c]);else judge(names[c],a,v);
    return;
   }
  }
  let header=null;
  for(const m of text.matchAll(/[^\r\n\u2028]+/g)){
   const line=m[0].replace(/^\uFEFF/,''),base=m.index+m[0].length-line.length;
   if(header){
    // The header returns above every page or part.
    if(line.trim()===header.line){protect(base,base+line.length);continue}
    if(/^[\s|:+-]*-{2,}[\s|:+-]*$/.test(line))continue;
    const row=cut(line,header.sep);
    if(row.length===header.types.length){
     row.forEach(([i,v],k)=>{if(header.types[k])value(header.types[k],base+i,v,header.names[k]);else judge(header.names[k],base+i,v)});
     continue;
    }
    header=null;
   }
   for(const sep of [';','\t','|','~','^',',','  ']){
    if(!line.includes(sep))continue;
    const row=cut(line,sep),names=row.map(c=>c[1].trim());
    if(row.length<2||!names.every(n=>/^[\p{L}_][\p{L}\d_ ./()#-]{0,47}$/u.test(n))||new Set(names).size!==names.length)continue;
    // Columns that are lined up with spaces: only capitals or short names make a header.
    if(sep==='  '&&(row.length<3&&!names.every(n=>n===n.toUpperCase())||names.some(n=>n.split(' ').length>3)))continue;
    const kinds=names.map(n=>typeFor(n)||extra[plain(n)]||(Roles.field(n)?.type?'ROLE':null));
    // PAN-OS and Cortex exports have their own parsers with stricter checks.
    if(!kinds.some(Boolean)||(kinds.filter(Boolean).length<2&&names.length<3&&!names.every(n=>Roles.field(n)))||/(?:device|firewall)[ _]name|serial|initiat(?:ed|or) |behaviou?r|(?:^|,)"?(?:event_id|description)/i.test(line))continue;
    // A header repeats no value that looks like data.
    if(names.some(n=>/\d{3}|@/.test(n)))continue;
    header={sep,line:line.trim(),types:kinds.map(k=>k==='ROLE'?null:k),names};protect(base,base+line.length);break;
   }
  }
 }

 // Other spellings of an address share the label of the plain form.
 function rewritten(text,known,put){
  const dot='(?:\\[\\.\\]|\\(\\.\\)|\\[dot\\]|\\(dot\\))';
  for(const m of text.matchAll(new RegExp('(?<![\\w.\\]])\\d{1,3}(?:(?:'+dot+'|\\.)\\d{1,3}){3}(?![\\w])','gi'))){
   if(!/[[(]/.test(m[0]))continue;
   const a=ip.parse(m[0].replace(new RegExp(dot,'gi'),'.'));if(a)put(a.type,m.index,m.index+m[0].length,'Defanged address',a);
  }
  for(const m of text.matchAll(/(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?=\.in-addr\.arpa)/gi)){
   const a=ip.parse(m[1].split('.').reverse().join('.'));if(a)put(a.type,m.index,m.index+m[1].length,'Reverse DNS',a);
  }
  for(const m of text.matchAll(/(?<!\d)(?<!\d[-_])(\d{1,3}(?:[-_]\d{1,3}){3})(?![\d]|[-_]\d)/g)){
   const a=ip.parse(m[1].replace(/[-_]/g,'.'));
   if(a&&(known?.has(a.hex)||/(?:^|[^a-z])ip[-_]?$/i.test(text.slice(Math.max(0,m.index-4),m.index)))){
    // The whole name ip-10-0-0-1. With a domain behind it, only the address itself.
    const own=/(?:^|[^a-z\d-])ip[-_]$/i.test(text.slice(Math.max(0,m.index-4),m.index))&&text[m.index+m[0].length]!=='.'?3:0;
    put(a.type,m.index-own,m.index+m[0].length,'Address in name',a);
   }
  }
  for(const m of text.matchAll(/(?<![\w.%+-])([\w.+-]{1,64})(\[@\]|\(at\)|\[at\]|@|%40)([a-z0-9-]+(?:(?:\[\.\]|\(\.\)|\[dot\]|\.)[a-z0-9-]+)+)/gi)){
   if(m[2]==='@'&&!/[[(]/.test(m[3]))continue;
   put('EMAIL',m.index,m.index+m[0].length,'Rewritten email',{canon:(m[1]+'@'+m[3].replace(/\[\.\]|\(\.\)|\[dot\]/gi,'.')).toLowerCase()});
  }
  for(const m of text.matchAll(/(?<![\w.@\]-])(?:[a-z0-9-]{1,63}(?:\[\.\]|\(\.\)|\[dot\]|\.)){1,8}[a-z]{2,24}(?![\w-])/gi)){
   if(!/[[(]/.test(m[0])||/@$|\]$/.test(text.slice(Math.max(0,m.index-1),m.index)))continue;
   put('DOMAIN',m.index,m.index+m[0].length,'Defanged domain',{canon:m[0].replace(/\[\.\]|\(\.\)|\[dot\]/gi,'.').toLowerCase()});
  }
 }
 return {each,typeFor};
})();
