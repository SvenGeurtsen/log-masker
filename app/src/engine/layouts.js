
// Fixed positions and phrases of log sources whose identities carry no usual field name.
// value(type,start,text,field) validates and records, technical(a,b) keeps event facts
// readable. Each rule describes a public log format, never a customer.
const SourceLayouts=(()=>{
 const at=(m,i)=>m.index+m[0].length-m[i].length;
 // Title, action and product fields explain an incident and name nobody.
 const factKey='(?:title|alert_?(?:name|title)|activity(?:_?display_?name)?|operation_?(?:name|type)?|action_?(?:type)?|event_?(?:name|type|source|category|action|simplename)?|aws_?region|region|product(?:_?name)?|vendor(?:_?name)?|provider(?:_?name)?|workload|cat_?desc|category|user_?agent|client_?app(?:_?used)?|conditional_?access_?status|trust_?type|logon_?type|status(?:_?(?:code|reason))?|sub_?status|result(?:_?type)?|reason|severity|access_?rights|signature|rule_?name|policy_?name|app(?:lication)?_?display_?name|protocol|service|subtype|type|kind)';
 const word="(?:St\\.|\\p{Lu}\\.|\\p{Lu}[\\p{L}'’-]*)",name=word+"(?:[ ](?:(?:van|de|der|den|het|'t|ter|ten|te|el|al|von|la|le|di|da)[ ]){0,3}"+word+"){1,3}";
 const shape=t=>Roles.object(t)||Roles.port(t)?null:DeviceNames.kind(t);
 const label=text=>/^\[[A-Z0-9]+_/.test(text);
 // Dutch and English nouns for something that happens or is counted: spoeling, facturatie.
 const activity=/(?:ing|ingen|atie|aties|ment|heid|teit|schap|tion|ness|ity|aal|sel|getal|maand|week|dag|jaar|uur|lijn|lijst|stand|standen|waarde|waarden|graad|kosten|bedrag|omzet|saldo|totaal)$/;
 // Two unknown words joined: an account when one of them is a name, or when neither is short, an
 // adjective or a thing.
 const twoNames=(a,b)=>[a,b].some(w=>given(w)||Surnames.has(w)||Surnames.account(w))||[a,b].every(w=>w.length>3&&!Roles.fixture(w)&&!Roles.host(w)&&!MadeUpPairs.adjective(w)&&!/(?:er|or|stof|temp|som|max|min|avg|calc|test|veld|punt)$/.test(w));
 // A given name, also one that English or Dutch uses for nothing else.
 const given=w=>Lexicon.name(w)||GivenNames.has(w.toLowerCase());

 function facts(text,technical){
  for(const m of text.matchAll(new RegExp('"'+factKey+'"\\s*:\\s*(?:\\{\\s*"value"\\s*:\\s*)?"((?:[^"\\\\]|\\\\.)*)(?=")','gi')))technical(at(m,1),m.index+m[0].length);
  for(const m of text.matchAll(new RegExp('(?<![\\w"])'+factKey+'\\s*[=:]\\s*"([^"\\r\\n]*)(?=")','gi')))technical(at(m,1),m.index+m[0].length);
  // Folders and programs that exist on every system.
  for(const m of text.matchAll(/[\\/](?:Downloads|Documents|Desktop|Pictures|Music|Videos|Favorites|AppData|Roaming|Local|LocalLow|Temp|Public|Default|ProgramData|Program Files(?: \(x86\))?|Windows|System32|SysWOW64|Users|Microsoft|Common Files|tmp|var|etc|usr|bin|sbin|opt|log|home|www|html|dev|proc|root)(?=[\\/"'\s,;]|$)/g))technical(m.index+1,m.index+m[0].length);
  // Enumerated results such as LogonSuccess in a column of their own.
  for(const m of text.matchAll(/(?<=[,;\t"=|]\s?)(?:Logon|Login|SignIn|Connection|Process|File|Registry|Network|Image|Service|User|Account|Password|Policy|Email|Url|Dns|Device|Alert|Audit|Session)(?:Success(?:ful)?|Fail(?:ed|ure)?|Attempt(?:ed)?|Created?|Deleted?|Modified|Renamed|Loaded|Started|Stopped|Blocked|Allowed|Found|Request|Accepted|Changed|Added|Removed|Reset|Locked|Unlocked|Closed|Opened|Execution)+(?=["\s,;\t|]|$)/g))technical(m.index,m.index+m[0].length);
  for(const m of text.matchAll(/\b(?:TCP|UDP|NONE|HIER)_[A-Z_]+(?:\/\d{3})?|\b(?:us|eu|ap|sa|ca|me|af|il)-(?:gov-)?(?:north|south|east|west|central)(?:east|west)?-\d\b|\bMozilla\/\d[^"\r\n]*|\bMicrosoft\.[A-Z]\w+(?:\/\w+)*\/(?:read|write|delete|action|register|listKeys)(?:\/action)?/g))technical(m.index,m.index+m[0].length);
 }

 function each(text,value,put,protect,technical,isFact){
  // Names found by their build-up alone never overrule a known event fact.
  facts(text,technical);
  const run=(type,re,field,test)=>{for(const m of text.matchAll(re)){const v=['PERSON','ORG'].includes(type)?m[1]?.replace(/(?<=\p{L}{3})\.+$/u,''):m[1];if(v&&!label(v)&&!isFact(m.index+m[0].lastIndexOf(m[1]))&&(!test||test(v,m)))value(type,m.index+m[0].lastIndexOf(m[1]),v,field)}};
  const unusual=v=>!Lexicon.known(v)&&!v.split(/[-_.]/).every(p=>!p||/^\d+$/.test(p)||Lexicon.known(p));

  const escapes=LogFormats.escapes(text);
  // DOMAIN\user in running text. File paths and registry keys have more or other parts.
  for(const m of text.matchAll(/(?<![\w\\/:.%$-])([A-Za-z][\w-]{1,20}(?:\.[\w-]+)*)(\\{1,2})([A-Za-z][\w.$-]{1,63})(?![\w$-]|\.\w)/g)){
   if(/^(?:HK[A-Z_]+|NT|AUTHORITY|SERVICE|BUILTIN|System32|SysWOW64|Windows|Microsoft|Software|Program|Files|Users|x86|NULL)$/i.test(m[1])||/\.(?:exe|dll|ps1|cmd|bat|sys|log|txt|docx?|xlsx?|pdf|zip|js|vbs|lnk|ini|xml|json)$/i.test(m[3])||(m[2].length===1&&/^[nrt]/.test(m[3])&&!/^[A-Z]/.test(m[1])&&Lexicon.known(m[1]))||(m[2].length===1&&/^[nrt][A-Z]/.test(m[3])&&Lexicon.known(m[3].slice(1))))continue;
   // In JSON one backslash starts an escape such as \n or \u00e9. A real one is doubled.
   if(m[2].length===1&&escapes?.around(m.index+m[1].length+1))continue;
   // More parts make it a path, unless the next backslash only starts a line break.
   const next=m.index+m[0].length,more=/^\s?\\/.exec(text.slice(next,next+2));
   if(more&&(text[next+more[0].length]==='\\'||!escapes?.around(next+more[0].length)))continue;
   const user=m[3].replace(/\.$/,'');
   if(!/^(?:\d|admin)/i.test(user)&&Lexicon.known(m[1])&&Lexicon.known(user)&&!Lexicon.name(user))continue;
   value('DOMAIN',m.index,m[1],'Windows account');value('USER',m.index+m[1].length+m[2].length,user,'Windows account');
  }

  // key:"value" pairs of Check Point, and the subject of a certificate or gateway.
  for(const m of text.matchAll(/(?<![\w"])([a-z][\w]{2,40}):"([^"\r\n]*)(?=")/g)){
   const pair=/^(.*\S)\s+\(([\w.\\-]+)\)$/.exec(m[2]),start=at(m,2);
   if(/user_name$|^user$/.test(m[1])){
    if(pair){value('PERSON',start,pair[1],m[1]);value('USER',start+m[2].lastIndexOf('(')+1,pair[2],m[1])}
    else value(/\s/.test(m[2])?'PERSON':'USER',start,m[2],m[1]);
   }else if(/machine_name$|host_?name$|^origin_name$/.test(m[1]))value('HOST',start,m[2],m[1]);
   else if(/sic_name$/.test(m[1])){
    const cn=/CN=([^,"]+)/i.exec(m[2]),o=/O=([\w-]+)/i.exec(m[2]);
    if(cn)value('HOST',start+cn.index+3,cn[1],m[1]);if(o)value('DOMAIN',start+o.index+2,o[1],m[1]);
   }
  }

  // Zeek and other tables that announce their columns with #fields.
  if(text.includes('#fields')){
   const kind={user:'USER',username:'USER',client_name:'USER',cname:'USER',hostname:'HOST',host_name:'HOST',server_nb_computer_name:'HOST',client:null,domainname:'DOMAIN',domain:'DOMAIN',host:'DOMAIN',query:'DOMAIN',server_name:'DOMAIN',mailfrom:'EMAIL',from:'EMAIL'};
   let columns=null;
   for(const m of text.matchAll(/[^\r\n\u2028]+/g)){
    if(m[0].startsWith('#fields')){columns=m[0].split('\t').slice(1).map(k=>kind[k.trim().toLowerCase()]||null);protect(m.index,m.index+m[0].length);continue}
    if(m[0].startsWith('#')||!columns)continue;
    const cells=m[0].split('\t');if(cells.length!==columns.length)continue;
    let p=m.index;cells.forEach((c,i)=>{if(columns[i]&&c!=='(empty)')value(columns[i],p,c,'Zeek column');p+=c.length+1});
   }
  }
  // Zeek connection lines without their header: time, uid, address, port, address, port.
  for(const m of text.matchAll(/^\d{10}\.\d+\t[A-Za-z0-9]{12,20}\t[^\t\r\n\u2028]+\t\d+\t[^\t\r\n\u2028]+\t\d+((?:\t[^\t\r\n\u2028]*)+)/gm)){
   let p=at(m,1);
   for(const c of m[1].split('\t').slice(1)){p++;
    if(/^[A-Za-z][\w.$-]{2,62}$/.test(c)&&unusual(c)&&!/^(?:tcp|udp|icmp|SF|S\d|REJ|RST\w*|SH\w*|OTH|[ShAaDdFfRrCcGgTtWwIiQq^]{1,12}|NTLM|KRB\w*|SSH-.*|C[A-Za-z0-9]{12,})$/.test(c))
     value(/[-\d]/.test(c)&&shape(c)==='host'?'HOST':/^[A-Z][A-Z0-9-]+$/.test(c)?'DOMAIN':'USER',p,c,'Connection log');
    p+=c.length}
  }

  // Squid native format: time, duration, client, result, bytes, method, URL, user, peer.
  for(const m of text.matchAll(/^\d{9,10}\.\d{3}\s+\d+ \S+ [A-Z_]+\/\d{3} \d+ [A-Z]+ \S+ (\S+)(?= [A-Z_]+\/)/gm))value('USER',at(m,1),m[1],'Proxy user');

  // Backup products write "Processing NAME" and "Creds: DOMAIN\user".
  run('HOST',/\b(?:Processing|Failed to (?:connect to|process)(?: host| server| VM)?|Unable to (?:connect to|reach)(?: host| server)?|VM name|for (?:host|server|VM)|connect to (?:host|server))[: ]+['"]?([A-Za-z][\w.-]*\w)(?=['"]?(?:\s|[.,;:)]|$))/g,'Backup job',unusual);

  // Cloud resource names.
  for(const m of text.matchAll(/\barn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):(?:(?:assumed-role|user|role)\/([^"\s]+))?/g)){
   const account=m.index+m[0].indexOf(m[1]);put('ACCOUNT',account,account+12,'Cloud account');
   if(m[2]){const parts=m[2].split('/'),last=parts.at(-1),start=m.index+m[0].length-last.length;if(/@/.test(last))value('EMAIL',start,last,'Role session');else if(/^arn:.*:user\//.test(m[0])||(/assumed-role/.test(m[0])&&parts.length>1&&!/^i-[\da-f]+$/.test(last)&&unusual(last)))value('USER',start,last,'Role session')}
  }
  for(const m of text.matchAll(/"(?:accountId|recipientAccountId|account_id|aws_account_id)"\s*:\s*"?(\d{12})(?!\d)/g))put('ACCOUNT',at(m,1),m.index+m[0].length,'Cloud account');
  for(const m of text.matchAll(/"(?:bucketName|bucket_?name|storageAccount(?:Name)?|vaultName|clusterName|dBInstanceIdentifier)"\s*:\s*"([^"]{3,80})(?=")/gi))value('IDENTIFIER',at(m,1),m[1],'Cloud resource');
  run('HOST',/(?<![\w/])(?:instances|virtualMachines|nodes|servers|hosts|machines|computers|vms)\/([A-Za-z][\w.-]*)(?![\w/])/g,'Cloud resource');
  run('HOST',/\/(?:virtualMachines|servers|clusters|managedClusters|virtualMachineScaleSets)\/([^/"\s]+)/gi,'Cloud resource');
  run('IDENTIFIER',/\/(?:resourceGroups|storageAccounts|vaults|sites|workspaces|registries)\/([^/"\s,;]{4,})/gi,'Cloud resource',v=>unusual(v)&&!Roles.object(v));

  // Entity lists of Sentinel and similar products: the type decides what a name means.
  for(const m of text.matchAll(/\{[^{}]{0,400}"Type"\s*:\s*"(account|host)"[^{}]{0,400}\}/gi))
   for(const f of m[0].matchAll(/"(?:Name|NetBiosName)"\s*:\s*"([^"]+)(?=")/gi))value(/^h/i.test(m[1])?'HOST':'USER',m.index+f.index+f[0].length-f[1].length,f[1],'Entity');

  // ESXi and vCenter: user@address, vm=NAME.
  for(const m of text.matchAll(/(?<![\w.%+-])([A-Za-z][\w.\\-]*)@(?=\[?(?:\d{1,3}\.){3}\d{1,3}|\[IP_)/g))value('USER',m.index,m[1],'Session');
  run('HOST',/\b(?:vm|vmname|guest)=["']?([^\s"',;=]+)/gi,'Virtual machine');
  run('USER',/\buser=(?:[A-Z][\w.]*\\)([\w.$-]+)/g,'Session');

  // Audit logs of MariaDB and MySQL: time, server, user, client, connection, query, action.
  for(const m of text.matchAll(/^\d{8} \d\d:\d\d:\d\d,([^,\r\n\u2028]+),([^,\r\n\u2028]*),([^,\r\n\u2028]+),\d+,\d+,[A-Z_]+,/gm)){
   let p=m.index+18;value('HOST',p,m[1],'Database audit');p+=m[1].length+1;value('USER',p,m[2],'Database audit');p+=m[2].length+1;value('HOST',p,m[3],'Database audit');
  }
  // Quoted values of an INSERT follow the order of its column list.
  for(const m of text.matchAll(/\bINSERT INTO [`"\w.]+ ?\(([^)]{1,400})\) VALUES ?\(((?:'(?:[^']|'')*'|[^)'])*)/gi)){
   const kind={naam:'PERSON',name:'PERSON',full_name:'PERSON',voornaam:'PERSON',achternaam:'PERSON',first_name:'PERSON',last_name:'PERSON',username:'USER',user:'USER',gebruikersnaam:'USER',plaats:'LOCATION',city:'LOCATION',bedrijf:'ORG',company:'ORG',adres:'ADDRESS',address:'ADDRESS',telefoon:'PHONE',phone:'PHONE'};
   const names=m[1].split(',').map(s=>kind[s.replace(/[`"\s]/g,'').toLowerCase()]);let i=0;
   for(const v of m[2].matchAll(/'((?:[^']|'')*)'|[^,']+(?=,|$)/g)){const t=names[i++];if(t&&v[1])value(t,m.index+m[0].length-m[2].length+v.index+1,v[1],'Database value')}
  }

  // Mail headers and traces.
  for(const m of text.matchAll(/^((?:From|To|Cc|Bcc|Reply-To|Sender|Van|Aan)[ \t]*:[ \t]*)([^\r\n\u2028]+)/gim)){
   const base=m.index+m[1].length;
   for(const part of m[2].matchAll(/(?:^|[;>]\s*,?\s*)["']?([^"'<>;[\]]{2,80}?)["']?\s*(?=<)/g)){const v=part[1].replace(/^[\s,]+/,'');if(/\p{Lu}/u.test(v)&&!/@/.test(v))value(/\b(?:B\.?V|N\.?V|Ltd|Inc|GmbH|Team|Afdeling|Helpdesk|Support)\b/i.test(v)?'ORG':'PERSON',base+part.index+part[0].indexOf(v),v,'Mail header')}
  }
  run('DOMAIN',/\b(?:smtp\.mailfrom|header\.from|header\.d|envelope-from|helo)=@?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi,'Mail header');

  // Chat exports: a name before or after the time, alone on its line or before a colon.
  run('PERSON',new RegExp('^\\[\\d{1,2}:\\d\\d(?::\\d\\d)?(?: [AP]M)?\\][ \\t]+('+name+')(?=[ \\t]*(?::|$))','gmu'),'Chat sender');
  const chat=(text.match(/^\[\d{1,2}:\d\d(?::\d\d)?\][ \t]+\p{Lu}\p{Ll}{1,20}: \S/gmu)||[]).length>1;
  // The same export with accounts: "[10:42] mbos: hello" and "[10:42] <mbos> hello".
  const talk=/^(?:\[?\d{1,2}:\d\d(?::\d\d)?\]?[ \t]+(?=\S)|(?=<))(?:<[ @+]?([A-Za-z][\w.-]{1,31})(?=> )|([A-Za-z][\w.-]{1,31})(?=: \S))/gm,lines=[...text.matchAll(talk)];
  if(lines.length>1||lines.length&&/^[^\r\n\u2028]*$/.test(text.trim()))for(const m of lines){const v=m[1]||m[2],start=m.index+m[0].length-v.length;
   if(!/^\p{Lu}\p{Ll}+$/u.test(v)&&!Lexicon.certain(v)&&!Roles.object(v)&&!Roles.port(v)&&!Products.known(v)&&shape(v)!=='host'&&(m[1]||/[\d._-]/.test(v)||!Lexicon.known(v)||lines.filter(x=>(x[1]||x[2])===v).length>1))value('USER',start,v,'Chat sender')}
  run('PERSON',/^\[\d{1,2}:\d\d(?::\d\d)?\][ \t]+(\p{Lu}\p{Ll}{1,20})(?=: \S)/gmu,'Chat sender',v=>!Lexicon.certain(v)&&(Lexicon.name(v)||!Lexicon.known(v)||chat));
  // "Mila Bos [10:42]: hello".
  run('PERSON',new RegExp('^('+name.replace('){1,3}','){0,3}')+')(?=[ ]\\[?\\d{1,2}:\\d\\d(?::\\d\\d)?\\]?:)','gmu'),'Chat sender',v=>!Lexicon.certain(v));
  // WhatsApp: date, time, name.
  run('PERSON',new RegExp('^\\[?\\d{1,2}[-/.]\\d{1,2}[-/.]\\d{2,4},? \\d{1,2}:\\d\\d(?::\\d\\d)?(?: [AP]M)?\\]?(?: -)? ('+name.replace('){1,3}','){0,3}')+')(?=: \\S)','gmu'),'Chat sender',v=>!Lexicon.certain(v));
  // first.last in running text, when neither part is a word that logs use.
  for(const m of text.matchAll(/(?<=^|[\s("'|;,<[=])([a-z]{3,})\.([a-z]{3,}(?:-[a-z]{3,})?)(?=[\s)"',;:!?|>\]&]|\.(?:\s|$)|$)/gm))
   if(!isFact(m.index)&&!Roles.object(m[0])&&!Roles.file(m[0])&&!activity.test(m[1])&&!activity.test(m[2])&&!Terms.strong(m[2])&&twoNames(m[1],m[2].split('-')[0])&&(!Lexicon.known(m[2])||Lexicon.name(m[1])&&!Lexicon.certain(m[2])&&!Roles.thing(m[2]))&&!Lexicon.certain(m[1])&&!Roles.thing(m[1])&&!DomainNames.real(m[0])&&!/^(?:exe|dll|sys|log|txt|xml|json|csv|conf|cfg|ini|zip|pdf|html?|php|jar|docx?|xlsx?|pptx?|odt|ods|rtf|md|eml|msg|png|jpe?g|gif|svg|bmp|tiff?|socket|timer|sock|yaml|yml|toml|lock|pid|tmp|bak|dat|msi|iso|img|vmdk|vhdx?|pem|crt|cer|pfx)$/.test(m[2]))value('USER',m.index,m[0],'Account name');
  // The same with an underscore, when both parts are unknown to every dictionary here.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&-])([a-z]{3,})_([a-z]{3,})(?![\w.@\\(-]|\s?=|["']\s*:)/g))
   if(!isFact(m.index)&&!/^(?:tbl|stg|idx|dim|fct|fact|tmp|vw|usp|fk|pk|src|dst|raw|trg|seq|col|cfg|pkg)$/.test(m[1])&&[m[1],m[2]].every(w=>!Lexicon.known(w)&&!Terms.strong(w)&&!Terms.weak(w)&&!activity.test(w)&&twoNames(m[1],m[2])&&!Roles.thing(w)&&!Roles.field(w)&&!Products.known(w))&&!Roles.object(m[0]))value('USER',m.index,m[0],'Account name');
  // One letter and a surname: q_vermond.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&-])([a-z])_([a-z]{4,})(?![\w.@\\(-]|\s?=|["']\s*:)/g))if(!isFact(m.index)&&!Lexicon.known(m[2])&&!Terms.strong(m[2])&&!activity.test(m[2])&&!Roles.thing(m[2])&&!Roles.field(m[2])&&!Products.known(m[2]))value('USER',m.index,m[0],'Account name');
  // A cell with two or three words that no dictionary holds, each with a capital: the name
  // of a person, or of an organization without a form.
  for(const row of text.matchAll(/[^\r\n\u2028]+/g)){
   const line=row[0],commas=(line.match(/,/g)||[]).length>3;if(line.length>4000||!/[|;\t]|::/.test(line)&&!commas)continue;
   for(const m of line.matchAll(new RegExp('(?<=^|::|[|;\\t'+(commas?',':'')+'][ ]?"?)(\\p{Lu}\\p{Ll}{2,}(?:[ ](?:(?:van|de|der|den|het|ter|ten|te|op|el|al|von|du|da|di|del)[ ]){0,3}\\p{Lu}\\p{Ll}[\\p{L}\'\u2019-]+){1,2})(?="?[ ]*(?:::|[|;\\t'+(commas?',':'')+']|$))','gu'))){
    const words=m[1].split(' ').filter(w=>/^\p{Lu}/u.test(w));
    if(words.every(w=>(!Lexicon.known(w)||Lexicon.name(w)||GivenNames.has(w.toLowerCase())||Surnames.has(w.toLowerCase())&&(Lexicon.name(words[0])||GivenNames.has(words[0].toLowerCase())))&&!Products.known(w)&&!Roles.thing(w.toLowerCase())&&!Roles.field(w)))value('PERSON',row.index+m.index,m[1],'Name in a cell');
   }
  }
  // VORST\204817 and sip:4821@: numbers in the place of an account.
  for(const m of text.matchAll(/(?<![\w\\/:.%$-])([A-Z][A-Z\d-]{1,20})\\{1,2}(\d{4,9})(?![\w\\.-])/g)){value('DOMAIN',m.index,m[1],'Windows account');value('USER',at(m,2),m[2],'Windows account')}
  for(const m of text.matchAll(/\bsips?:([\w.+-]{2,64})(?=@)/gi))value('USER',at(m,1),m[1],'SIP address');
  for(const m of text.matchAll(new RegExp('(?<![\\w-])(?:'+Roles.accountCue+'|'+Roles.actorCue+')[ ]?[:#]?[ ]?["\'`(<\\[]?(\\d{5,9})(?![\\w:%/-]|\\.\\d|[ ](?:ms|sec|bytes|items|times|keer|x)\\b)','g')))if(!Slots.counting(text.slice(Math.max(0,at(m,1)-40),at(m,1))))value('USER',at(m,1),m[1],'Account number');
  // "Bos, Mila" and "Berg, Mila van den": a cell with the surname in front.
  {const part="\\p{Lu}[\\p{L}'\u2019-]{1,32}",mixed=s=>s.split(' ').every(w=>!/^\p{Lu}{3,}$|\p{Ll}\p{Lu}/u.test(w.replace(/^(?:Mc|Mac|De|Van|Le|La|Di)(?=\p{Lu})/u,''))),small="(?:van|de|der|den|het|'t|ter|ten|te|op|el|al|von|du|da|di|del|dos|la|le)";
   for(const m of text.matchAll(new RegExp('(?<=^|[;|~^*\\t"\'=>(\\[]|[>:|;] )((?:(?:'+part+'|'+small+')[ ]){0,3}'+part+'),[ ]('+part+'(?:[ ](?:'+part+'|\\p{Lu}\\.)){0,2})((?:[ ]'+small+'){0,3})(?=\\s*(?:[;|~^*\\t"\'<>)\\]\\\\\\r\\n\\u2028]|$))','gmu'))){
    const words=(m[1]+' '+m[2]).split(' ');
    if(mixed(m[1]+' '+m[2])&&!words.every(w=>Lexicon.certain(w))&&!words.some(w=>Products.certain(w)||Roles.field(w)||Roles.thing(w.toLowerCase())))value('PERSON',m.index,m[0],'Surname first');
   }
   // In a sentence a given name that is no word tells the same: "owner Dos Santos, Evelien".
   for(const m of text.matchAll(new RegExp('(?<![\\p{L}\\d_.@\\\\/-]|, )((?:(?:van|de|der|den|ter|ten|Van|De|Der|Den|Ter|Ten|El|Al|Dos|Da|Di|Von|Mac)[ ]){0,3}\\p{Lu}[\\p{L}\'\u2019]{2,}(?:-\\p{Lu}[\\p{L}\'\u2019]+)?),[ ](\\p{Lu}\\p{Ll}+(?:-\\p{Lu}\\p{Ll}+)?)((?:[ ]'+small+'){0,3})(?![\\p{L}\\d]|,)','gu'))){
    const last=m[1].split(' ').at(-1);
    if(given(m[2].split('-')[0])&&(Surnames.has(last.toLowerCase())||!Lexicon.known(last)&&!Lexicon.name(last))&&!Products.known(last)&&!Roles.field(last)&&!isFact(m.index)&&!/\p{Lu}[\p{L}'\u2019.-]*[ ]$/u.test(text.slice(Math.max(0,m.index-24),m.index))&&!/^[ ]\p{Lu}/u.test(text.slice(m.index+m[0].length,m.index+m[0].length+2)))value('PERSON',m.index,m[0],'Surname first');
   }
   // With initials the form is clear enough anywhere: "volgens Berg, M.J. van den".
   for(const m of text.matchAll(new RegExp('(?<![\\p{L}\\d_.@\\\\/-])((?:(?:'+part+'|'+small+')[ ]){0,3}'+part+'),[ ]((?:\\p{Lu}\\.[ -]?){0,4}\\p{Lu}\\.(?:[ ]'+small+'(?![\\p{L}\\d]))*)(?![\\p{L}\\d])','gu'))){
    // Words of the sentence in front of the surname, and words that name no person.
    // In a list the initials can belong to the next one: "Mila Berg, S. Vermond".
    const next=/^[ ](\p{Lu}\p{Ll}[\p{L}'\u2019-]+)/u.exec(text.slice(m.index+m[0].length,m.index+m[0].length+40));
    if(!mixed(m[1])||next&&!Lexicon.known(next[1])||/\p{Lu}\.[ ]?$/u.test(text.slice(Math.max(0,m.index-3),m.index)))continue;
    const words=m[1].split(' ');let skip=0;
    while(skip<words.length-1&&/^\p{Lu}/u.test(words[skip])&&(Lexicon.certain(words[skip])&&!/^(?:Van|De|Den|Der|Het|Ter|Ten|Te|El|Al|La|Le|Von|Dos|Da|Di|Du)$/.test(words[skip])||Roles.field(words[skip])||Roles.thing(words[skip].toLowerCase())))skip++;
    const cutoff=words.slice(0,skip).join(' ').length+(skip?1:0),last=words.at(-1);
    if(!Lexicon.certain(last)&&!Products.certain(last)&&!Roles.thing(last.toLowerCase())&&!Roles.field(last))value('PERSON',m.index+cutoff,m[0].slice(cutoff),'Surname first');
   }}
  run('PERSON',new RegExp('^('+name+')(?=[ \\t]+(?:\\d{1,2}[-/]\\d{1,2}(?:[-/]\\d{2,4})?[ \\t]+)?\\d{1,2}:\\d\\d(?: [AP]M)?[ \\t]*$)','gmu'),'Chat sender');

  // Ticket fields on their own line.
  const field=(type,words)=>{for(const m of text.matchAll(new RegExp('(?:^[ \\t]*|[,;][ \\t]+)(?:'+words+')[ \\t]*:[ \\t]+([^\\r\\n\\u2028:;]{2,80}?)(?=[ \\t]*(?:$|;|,[ \\t]*[\\p{L} ]{2,24}:))','gimu')))if(!/[<>{}=]/.test(m[1])){
   // "Toegewezen aan: kvrm, antwoord met x": the sentence goes on behind the name.
   const own=type==='PERSON'&&/^([^,]{2,60}),[ \t]+\p{Ll}/u.exec(m[1])?.[1]||m[1];value(type==='PERSON'&&/^[a-z\d][\w.$-]*$|^\d{4,9}$|^[A-Z\d]{3,}$/.test(own)?'USER':type,at(m,1),own,'Ticket field')}};
  field('PERSON','Caller|Opened by|Requested (?:by|for)|Assigned to|Reported by|Contact(?: person)?|Customer contact|Aanvrager|Aangemaakt door|Melder|Gemeld door|Contactpersoon|Toegewezen aan|Behandelaar|Naam');
  field('ORG','Company|Customer|Organi[sz]ation|Client|Bedrijf|Klant|Organisatie|Instelling');
  field('LOCATION','Location|City|Site|Locatie|Vestiging|Plaats|Woonplaats');
  field('HOST','Configuration item|CI|Affected (?:host|device|system|CI)|Computer|Device|Hostname|Configuratie-?item|Apparaat|Systeem|Werkplek');

  // Legal forms that follow the name of an organization.
  for(const m of text.matchAll(/(?<![\p{L}\d_-])((?:\p{Lu}[\p{L}&'\u2019-]+[ ]){1,4})(B\.V\.|N\.V\.|b\.v\.|n\.v\.|Sp\. z o\.o\.|& Zn\.|& Zonen|U\.A\.|V\.O\.F\.|C\.V\.|S\.A\.|BV|NV|VOF|BVBA|VZW|S\.p\.A\.|S\.r\.l\.|s\.r\.o\.|d\.o\.o\.|z\.o\.o\.|Kft\.?|SAS|ASA|AS|Ltd|LLC|LLP|Inc|PLC|Pty|Corp|GmbH|AG|KG|AB|A\/S|ApS|Oyj?|SARL|SRL|SpA|Stichting)(?![\p{L}\d])/gu)){
   const words=m[1].trim().split(' ');let skip=0;
   while(skip<words.length-1&&(Lexicon.certain(words[0+skip])||/^(?:Offerte|Factuur|Invoice|Quote|Order|Namens|Klant|Customer|Voor|Bij|Van|For|From|At|The|De|Het|Naam|Name)$/i.test(words[skip])))skip++;
   const cutoff=words.slice(0,skip).join(' ').length+(skip?1:0);if(skip===words.length-1&&Lexicon.certain(words[skip])||/^(?:Stichting|Namens)$/.test(words[skip])||m[2]==='Stichting'&&words.length-skip<2)continue;value('ORG',m.index+cutoff,m[0].slice(cutoff).replace(/(?<=\p{L}{3})\.$/u,''),'Legal form');
  }
  // "Zainab Halloran: no, that one": two words that no log uses, then a message.
  for(const m of text.matchAll(/^(\p{Lu}\p{Ll}{2,14}) ((?:(?:van|de|der|den|ter|ten|el|al|von|la) ){0,2}\p{Lu}[\p{L}'\u2019-]{2,20})(?=: \p{Ll})/gmu))if(!Lexicon.known(m[1])&&!Lexicon.known(m[2].split(' ').at(-1)))value('PERSON',m.index,m[0],'Chat sender');
  // A common first name followed by a surname that is no ordinary word.
  const full=/(?<![\p{L}\d_.@\\/'\u2019-])(\p{Lu}\p{Ll}{2,14})[ ]((?:(?:in|uit|op|aan)[ ](?=(?:'t|de|den|der|het)[ ]))?(?:(?:van|de|der|den|het|'t|ter|ten|te|el|al|von|la|le|di|da|dos|du)[ ]){0,3}\p{Lu}\p{Ll}[\p{L}'\u2019-]+)(?![\p{L}\d_@\\/]|\.\w)/gu;
  for(let m;m=full.exec(text);){
   const last=m[2].split(' ').at(-1);
   // "Notitie Noor Visser": the name can start at the second word.
   if(!Lexicon.name(m[1])){full.lastIndex=m.index+m[1].length;continue}
   if((m[2]!==last||!Lexicon.known(last))&&!Products.known(last)&&!isFact(m.index))value('PERSON',m.index,m[0],'Known first name');
  }
  // VERMOND Quirine, DEN BOER Mila: the family name in capitals.
  for(const m of text.matchAll(/(?<![\p{L}\d_.@\\/-])((?:(?:VAN|DE|DER|DEN|TEN|TER|EL|AL|IN|'T|LA|LE|DOS|DA|DI) ){0,3}\p{Lu}[\p{Lu}'\u2019-]{2,}) (\p{Lu}\p{Ll}{1,14})((?: (?:van|de|der|den|ten|ter|el|al|in|'t|uit|la|le|dos|da|di)){0,3})(?![\p{L}\d_@\\/-])/gu)){const last=m[1].split(' ').at(-1);if(given(m[2])&&!isFact(m.index)&&!Lexicon.certain(last)&&!Products.known(last)&&!Terms.strong(last.toLowerCase())&&!Roles.thing(last.toLowerCase()))value('PERSON',m.index,m[0],'Surname first')}
  // Names that need no support from the words around them: a machine that says its role and
  // place, and an account that is made of the name of a person.
  for(const m of text.matchAll(/(?<![\w.@%&?-])[A-Za-z][\w-]*(?:\.[a-z][\w-]*)*(?![\w@\\(-]|\.\w|\s?=(?!=)|["']\s*:)/g)){
   const v=m[0];if(v.length<4||v.length>40||!/[\d._-]/.test(v)||isFact(m.index)||label(v)||Roles.port(v)||Products.known(v)&&!DeviceNames.formal(v)||Roles.term(v))continue;
   const before=text.slice(Math.max(0,m.index-48),m.index);
   if(!v.includes('.')&&(DeviceNames.formal(v)||DeviceNames.strong(v))){if(!Roles.labelled(before,text.slice(m.index+v.length,m.index+v.length+24)))value('HOST',m.index,v,'Device name')}
   else if(!DomainNames.real(v)&&!/[\\/]$/.test(before)&&Surnames.personal(v))value('USER',m.index,v,'Account name');
  }
  // An initial with a surname: H. Chukwu, R.E. in 't Veld. And someone who speaks in a chat or
  // a log with times: "17:43 Giacomo: bel me".
  for(const m of text.matchAll(/(?<![\p{L}\d_.@\\/&-])((?:\p{Lu}\p{Ll}[\p{L}'\u2019-]+[ ](?=\p{Lu}\.))?(?:\p{Lu}\.[ ]?){1,4})((?:(?:van|de|der|den|het|in|uit|op|ter|ten|te|el|al|von|la|le|di|da|dos|'t)[ ]){0,3}\p{Lu}[\p{L}'\u2019-]{2,}(?:-\p{Lu}\p{L}+)?)(?![\p{L}\d_@\\/]|\.\w)/gu)){const last=m[2].split(' ').at(-1);if(!isFact(m.index)&&!Products.known(last)&&!/\p{Ll}\p{Lu}/u.test(last.replace(/^(?:Mc|Mac|De|Van|Le|La|Di)(?=\p{Lu})/u,''))&&(!Lexicon.known(last)||Surnames.has(last.toLowerCase())))value('PERSON',m.index,m[0],'Initials with a surname')}
  for(const m of text.matchAll(/^[ \t]*[[(<]?(?:\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}[ T])?\d{1,2}:\d\d(?::\d\d)?[\])>]?[ ]((?:\p{Lu}\.[ ]?){0,3}\p{Lu}[\p{Ll}'\u2019-]{1,20}(?:(?:[ ](?:van|de|der|den|ter|ten|el|al|von|in|'t|op|la)){0,3}[ ]\p{Lu}[\p{L}'\u2019-]{2,24})?)(?=: \S)/gmu)){const words=m[1].split(' ').filter(w=>/^\p{Lu}\p{Ll}/u.test(w));if(words.length&&words.every(w=>Lexicon.name(w)||Surnames.has(w.toLowerCase())||!Lexicon.known(w)&&!Terms.strong(w.toLowerCase())&&!Roles.field(w)&&!Products.known(w)&&!/(?:ing|tie|heid|ment|tion|eid|sel|te|er|or|us|al|en)$/.test(w)))value('PERSON',at(m,1),m[1],'Chat sender')}
  // "mvos (Vos, M.)", "door mvos (Mila Bos)": an account with the name of its owner.
  for(const m of text.matchAll(/(?<![\w.@\\/-])([A-Za-z][\w.-]{1,24})(?= \((?:\p{Lu}[\p{L}'\u2019-]+(?: \p{Lu}[\p{L}'\u2019-]+){0,2}, (?:\p{Lu}\.){1,4}|\p{Lu}\p{Ll}+ (?:(?:van|de|der|den|ter|ten|el|al) ){0,3}\p{Lu}\p{Ll}+)\))/gu))if(!Lexicon.known(m[1])&&!Roles.field(m[1])&&!Roles.term(m[1])&&/^[a-z\d._-]+$|^[A-Z\d]+$/.test(m[1])&&/\b(?:by|door|from|van|user|account|as|als|for|voor|login|gebruiker)[ ]$/i.test(text.slice(Math.max(0,m.index-12),m.index)))value('USER',m.index,m[1],'Account with a name');
  // An account with the sign of a machine or a service: svc_printrun$, app-mailrun$.
  for(const m of text.matchAll(/(?<![\w$%{(@.\\/-])([A-Za-z][\w.-]{2,40}\$)(?![\w({$])/g)){const v=m[1].slice(0,-1);if(!isFact(m.index)&&(/[-_.\d]/.test(v)||!Lexicon.known(v)&&!Roles.strong(v)&&!Roles.weak(v)))value('USER',m.index,m[1],'Account name')}
  // A floor or a room in front: 12studio-pc3.
  for(const m of text.matchAll(/(?<![\w.@\\/-])\d{1,3}[a-z]{3,14}-?(?:pc|ws|tc|lt|nb|prt|prn|ap|cam|tv|kiosk|tab|laptop|desktop)\d{1,3}(?![\w-]|\.\w)/gi))value('HOST',m.index,m[0],'Device name');
  // The number of a person behind a word for one: "Medewerker 704188", "badge nr. 004188".
  for(const m of text.matchAll(/(?<![\p{L}\d_-])(\p{L}{3,24})(?:[ ](?:nummer|number|nr\.?|no\.?|id|code|is|met personeelsnummer|with number)){0,2}(?:[ ]?[:=#][ ]?|[ ])[<([#]?(\d{4,9})(?![\w:%/-]|[.,]\d|[ ](?:ms|sec|seconds|bytes|items|times|keer|x|of|van de|euro|eur|km|kg)\b)/gu)){
   const w=m[1].toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,''),long=m[2].length>4||m[2][0]==='0';
   if(long&&!Numbers.date(m[2])&&!isFact(at(m,2))&&(Roles.user(w)&&!/^(?:uid|account|admin)$/.test(w)||Roles.split(w).some(x=>Roles.user(x)&&x!=='uid')||/^(\p{L}+?)s?(?:nummer|nr)$/u.test(w)&&Roles.user(/^(\p{L}+?)s?(?:nummer|nr)$/u.exec(w)[1])||Roles.about(w)?.guess))value('USER',at(m,2),m[2],'Number of a person');
  }
  // Two or three names joined to one firm: "Vlier, Oost & Partners", "Vlier & Oost plc".
  for(const m of text.matchAll(/(?<![\p{L}\d_.@\\/-])(\p{Lu}[\p{L}'\u2019-]+(?:(?:,[ ]|[ ]&[ ]|[ ]en[ ]|[ ]and[ ]|[ ])\p{Lu}[\p{L}'\u2019-]+){0,4})((?:[ ](?:&|en|and)[ ](?:Partners|Zonen|Zn\.?|Zoon|Sons|Co\.?|Dochters)|,?[ ](?:B\.V\.|N\.V\.|BV|NV|plc|PLC|Ltd\.?|LLC|LLP|Inc\.?|GmbH|ApS|A\/S|S\.A\.|SARL|S\.r\.l\.|U\.A\.|VOF|v\.o\.f\.|Oyj?)))(?![\p{L}\d_])/gu)){
   const words=m[1].split(/(?<=[ ])/);let skip=0;
   // Words of the sentence in front: "Called Vlier & Oost Ltd".
   while(skip<words.length-1&&!/[,&]/.test(words[skip])&&!/^(?:&|en|and)[ ]$/.test(words[skip+1]||'')&&(Lexicon.known(words[skip].trim())||Roles.field(words[skip].trim())||Terms.strong(words[skip].trim().toLowerCase())))skip++;
   const cutoff=words.slice(0,skip).join('').length;if(!/^(?:&|en|and)[ ]/.test(m[0].slice(cutoff)))value('ORG',m.index+cutoff,m[0].slice(cutoff),'Organization form');
  }
  // A given name alone, when it is no word in English or Dutch: "Actie Tigran: bel terug".
  for(const m of text.matchAll(/(?<![\p{L}\d_.@\\/&'\u2019-]|\p{Lu}[\p{L}.'\u2019-]{0,24},? )\p{Lu}\p{Ll}{2,14}(?![\p{L}\d_@\\/&-]|\.\w|\s?=|["']\s*:| \p{Lu}| (?:van|de|der|den|ter|ten|el|al|von|di|da|dos|du|'t|(?:in|uit|op|aan) (?:'t|de|den|der|het))[ ]\p{Lu}| (?:van|de|der|den|ter|ten|el|al|von|di|da) (?:de|der|den|la|het) \p{Lu})/gu))if(Lexicon.name(m[0])&&!IC.isWord(m[0].toLowerCase())&&!Products.known(m[0])&&!Roles.field(m[0])&&!isFact(m.index))value('PERSON',m.index,m[0],'Known first name');
  // account@machine without a domain: "ext.mbos@kassa17 -> server2". Behind the sign of a
  // database session stands the name of the database, which often has an underscore.
  for(const m of text.matchAll(/(?<![\w.@/:\\+-])([A-Za-z\d][\w.$-]{1,40})@([A-Za-z\d][\w-]{1,40})(?![\w@:/.-])/g)){
   if(isFact(m.index)||/^(?:sha\d+|md5|v?\d+)$/i.test(m[2])||Products.known(m[1])||Roles.term(m[1]))continue;
   if(!IdentityRules.genericUser(m[1]))value('USER',m.index,m[1],'Session');
   if(!m[2].includes('_')&&!Roles.strong(m[2])&&!Lexicon.certain(m[2])&&!/^\d+$/.test(m[2]))value('HOST',m.index+m[1].length+1,m[2],'Session');
  }
  // Garage Vermond, Bakkerij Drie Larken: a kind of shop or firm with its own name behind it.
  for(const m of text.matchAll(/(?<![\p{L}\d_.@\\/-])(?:Garage|Bakkerij|Slagerij|Drukkerij|Kwekerij|Apotheek|Kapsalon|Hotel|Restaurant|Caf\u00e9|Cafe|Bistro|Brasserie|Autoschade|Autobedrijf|Koelhuis|Rederij|Dierenkliniek|Tandartspraktijk|Huisartsenpraktijk|Makelaardij|Bibliotheek|Museum|Theater|Zwembad|Camping|Kinderdagverblijf|Scholengemeenschap|Co\u00f6peratie|Cooperatie|Firma|Autohaus|Boulangerie|Laboratoire|Laboratoires|Trattoria|Clinica|Farmacia|Banca|Casa|Weingut|Brouwerij|Molen|Boerderij|Hoeve|Atelier|Studio|Galerie|Woningcorporatie|Accountantskantoor|Advocatenkantoor) (?:(?:De|Het|'t|Au|La|Le|Van|Der|Ter|Ten|Drie|Vier|Zeven) ){0,2}\p{Lu}[\p{L}'\u2019-]+(?: \p{Lu}[\p{L}'\u2019-]+)?(?![\p{L}\d_])/gu)){const own=m[0].split(' ').slice(1).filter(w=>!/^(?:De|Het|'t|Au|La|Le|Van|Der|Ter|Ten|Drie|Vier|Zeven)$/.test(w));if(!isFact(m.index)&&own.some(w=>!Lexicon.certain(w)&&!Terms.strong(w.toLowerCase())&&!Roles.thing(w.toLowerCase())))value('ORG',m.index,m[0],'Organization form')}
  // Port of Larkspur, City of Larkspur.
  for(const m of text.matchAll(/(?<![\p{L}\d_.@\\/-])(?:Port|City|Town|County|Borough|Municipality|Bank|Museum|Friends|College|Archdiocese|Diocese|State|Province) of (?:the )?\p{Lu}\p{Ll}[\p{L}'\u2019-]+(?: \p{Lu}\p{Ll}[\p{L}'\u2019-]+)?(?![\p{L}\d_])/gu)){const last=m[0].split(' ').at(-1);if(!Lexicon.certain(last)&&!Roles.thing(last.toLowerCase())&&!Terms.strong(last.toLowerCase()))value('ORG',m.index,m[0],'Organization form')}
  // Forms of organizations that are always followed by their own name.
  run('ORG',new RegExp("\\b((?:Gemeente|Provincie|Stichting|Vereniging|Waterschap|Ministerie van|Universiteit(?: van)?|University of|Hogeschool|Ziekenhuis|Zorggroep|Drukkerij|Notariskantoor|Basisschool|Co[öo]peratie|\\p{Lu}\\p{Ll}+(?:bedrijf|onderneming|maatschappij|vereniging|cooperatie|groep|kantoor|handel|centrum|stichting|school|kwekerij|makelaardij|transport|advies|techniek|bouw|zorg|kliniek|winkel|fabriek|drukkerij|bakkerij|slagerij|apotheek|praktijk))[ ]"+name.replace('){1,3}','){0,3}')+')','gu'),'Organization form');
  // Two to four words with a capital of which the last one names a kind of organization.
  const kindOfOrg='(?:Reizen|Travel|Tours|Uitgevers|Uitgeverij|Publishers|Publishing|Collective|Collectief|Architecten|Architects|Vastgoed|Woningcorporatie|Accountants|Notariaat|Verhuur|Rentals|Installaties|Interieur|Evenementen|Theater|Omroep|Broadcasting|Shipping|Rederij|Lines|Kinderopvang|Thuiszorg|Rijschool|Homes?|Clinics|Schools|Stores?|Supplies|Systems|Holdings|Brothers|Freight|Haulage|Couriers|Catering|Facilities|Properties|Estates|Farms|Brewery|Bakery|Library|Museum|Council|Group|Groep|Holdings?|Partners|Consulting|Consultancy|Consultants|Associates|Services|Solutions|Logistics|Logistiek|Transport|Freight|Shipping|Works|Industries|Industrie|Foods|Cooperative|Bank|Insurance|Verzekeringen|Care|Zorg|Zorggroep|Kliniek|Clinic|Hospital|Ziekenhuis|College|University|Universiteit|Academy|Academie|School|Institute|Instituut|Foundation|Studios?|Agency|Retail|Instruments|\\p{Lu}\\p{Ll}{2,}(?:techniek|verzekeringen|zorg|bouw|groep|handel|diensten|advies|beheer)(?![ ]\\p{Lu}\\p{Ll})|Trading|Handel|Bouw|Techniek|Energy|Energie|Pharma|Laboratories|Airlines|Hotels|Advies|Makelaars|Notarissen|Advocaten|Onderwijs|Company|Enterprises|Ventures)';
  for(const m of text.matchAll(new RegExp('(?<![\\p{L}\\d_.@\\\\/-])((?:\\p{Lu}[\\p{L}&\'\u2019-]+[ ](?:(?:and|en|&)[ ])?){1,4})(?:'+kindOfOrg+'[ ]){0,2}'+kindOfOrg+'(?:[ ](?:District|Board|Trust|Council|International|Nederland|Netherlands|Belgium|Europe|Benelux|Global|Group|Groep|BV|NV|Ltd|Inc|LLC|GmbH))*(?![\\p{L}\\d_-])','gu'))){
   const words=m[1].trim().split(' ');let skip=0;
   // Words of the sentence in front of the name, unless a preposition already opens it.
   const opened=/(?:^|[^\p{L}])(?:voor|van|bij|namens|door|met|aan|for|from|at|by|with|of|to)[ ]$/u.test(text.slice(Math.max(0,m.index-8),m.index));
   while(!opened&&skip<words.length&&(Lexicon.certain(words[skip])&&!(skip&&/^\p{Lu}/u.test(words[skip]))||/^\p{Ll}/u.test(words[skip])||Roles.field(words[skip])?.type))skip++;
   const rest=words.slice(skip).filter(w=>/^\p{Lu}/u.test(w));
   if(!rest.length||rest.every(w=>Lexicon.certain(w)||Products.known(w)||Roles.thing(w.toLowerCase()))||rest.some(w=>Products.certain(w)))continue;
   const cutoff=words.slice(0,skip).join(' ').length+(skip?1:0);value('ORG',m.index+cutoff,m[0].slice(cutoff),'Organization form');
  }
  // "Technicus Mila Bos", "Operator Mila Bos": the role is in front of the name.
  for(const m of text.matchAll(new RegExp('(?<![\\p{L}\\d_-])(\\p{L}{4,}):?[ ]+('+name.replace('{1,3}','{1,2}')+')(?![\\p{L}\\d_@\\\\/-]|\\.\\w)','gu')))if(Roles.identity(m[1].toLowerCase())==='USER'&&!m[2].split(' ').some(w=>/^\p{Lu}/u.test(w)&&(Products.known(w)||Roles.field(w)||Roles.thing(w.toLowerCase())))&&!m[2].split(' ').every(w=>Lexicon.certain(w)))value('PERSON',at(m,2),m[2],'Person behind a role');
  // Personal documents carry the name of their subject.
  run('PERSON',new RegExp('\\b(?:Contract|CV|Curriculum|Resume|Salarisstrook|Loonstrook|Payslip|Dossier|Personeelsdossier|Paspoort|Passport|Beoordeling|Sollicitatie)[ _-]+('+name+')(?=[ _-]|\\.\\w{2,5}\\b)','gu'),'Personal document');

  // Letters: greeting and signature.
  run('PERSON',new RegExp('^(?:Beste|Hoi|Hallo|Dag|Hi|Hello|Dear)[ \\t]+(\\p{Lu}[\\p{L}\'’-]+(?:[ ](?:(?:van|de|der|den|ter|ten|el|al)[ ]){0,2}\\p{Lu}[\\p{L}\'’-]+){0,2})(?=[ \\t]*[,!.\\r\\n\\u2028]|$)','gmu'),'Greeting',v=>!/^(?:Team|Collega|Allen|Iedereen|All|Everyone|Colleague|Customer|Klant|Helpdesk|Support|Sir|Madam)/.test(v));
  run('PERSON',/\b(?:heer|mevrouw|mevr\.|dhr\.|mw\.|Mr\.?|Mrs\.?|Ms\.?|Dr\.?)[ \t]+((?:(?:van|de|der|den|het|'t|ter|ten|te|el|al|von)[ ]){0,3}(?:St\.[ ])?\p{Lu}[\p{L}'’-]+(?:[ ]\p{Lu}[\p{L}'’-]+)?)/gu,'Form of address',v=>!Lexicon.known(v)||Lexicon.name(v));
  run('PERSON',/(?:groet(?:en|jes)?|regards|gegroet|sincerely|wishes|dank),?[ \t]*\r?\n+[ \t]*((?:\p{Lu}\.[ ]?){1,3}(?:(?:van|de|der|den|het|'t|ter|ten|el|al)[ ]){0,3}\p{Lu}[\p{L}'’-]+|\p{Lu}[\p{L}'’-]+(?:[ ](?:(?:van|de|der|den|ter|ten|el|al)[ ]){0,2}\p{Lu}[\p{L}'’-]+){0,2})[ \t]*(?=\r?\n|$)/giu,'Signature',v=>/^\p{Lu}/u.test(v));

  // Accounts and devices named in a sentence.
  run('USER',/\b(?:[Aa]ccount|[Gg]ebruiker(?:saccount)?|[Uu]ser(?: ?[Nn]ame)?|[Ll]ogin|[Cc]reds?|[Oo]wner)[ \t]*:?[ \t]+['"]?([A-Za-z][\w.-]*[\w$])(?![\w\\=]|\s*[=(]|:\S)/g,'Account in text',v=>unusual(v)&&!/^[A-Z]\p{Ll}+$|^(?:OK|FAILED|FAIL|ERROR|SUCCESS|DENIED)$/u.test(v)&&!Roles.fixed(v)&&!Products.known(v));
  run('USER',/\b(?:login|inlog\w*|credentials?|toegang\w*|access|account|portal|beheer\w*|ssh|rdp|vpn)\b[^\r\n\u2028:]{0,40}:[ \t]*([A-Za-z][^\s/|]{1,63})(?=[ \t]+[/|][ \t]+\S{6,})/gi,'Login pair');
  run('HOST',/\b(?:[Hh]ost|[Ss]erver|[Ll]aptop|[Ww]erkstation|[Ww]orkstation|[Cc]omputer|[Mm]achine|[Tt]oestel|[Pp][Cc]|VM|richting|towards|[Ii]solated|[Gg]e[ïi]soleerd)(?:[ \t]*[:(][ \t]*|[ \t]+)['"]?([A-Za-z][\w-]*[\w])(?![\w\\=-]|\.\w|\s*=)/g,'Device in text',v=>unusual(v)&&(/[\d-]/.test(v)||/[A-Z]{2}/.test(v)));
  // The same places for names that are ordinary words, such as "server maple-12". A rule,
  // a job or a release has a last word that says so.
  const token='["\'`(<\\[\u2018\u201c]?([A-Za-z][\\w-]*(?:\\.[\\w-]+)*[\\w$])(?![\\w\\\\]|\\.\\w|\\s*=)',follows=/^["'`)\u2019\u201d]?(?:\s*(?:[.,;:!?)\]|\r\n\u2028]|$)|\s+(?:is|was|has|had|does|did|can|cannot|could|will|would|from|logged|failed|went|got|keeps?|heeft|had|kan|kon|werd|wordt|gaat|blijft|geeft|vanaf|sinds|staat|draait|meldt|reageert|using|tried|tries|opened|changed|reports?|stopped|started|disconnected|connected|rejected|denied|expired|expires|verloopt|geweigerd|geblokkeerd)\b)/;
  const places=(type,cue,test,field,weak)=>{for(const m of text.matchAll(new RegExp('(?<![\\w-])'+cue+'(?:[ ]?[:(][ ]*|[ ](?:(?:named|called|genaamd|met naam|heet(?: nu)?|is called|is named|the|de|het)[ ])?)'+token,'g'))){
   const start=at(m,1),v=m[1];if(!label(v)&&!/^[A-Z\d]+_(?:IP)?\d{3,}$/.test(v)&&!isFact(start)&&!(weak&&!DeviceNames.strong(v)&&Roles.labelled(text.slice(Math.max(0,start-48),start),text.slice(start+v.length,start+v.length+24)))&&(/\d/.test(v)||!Roles.field(v))&&test(v,text.slice(start+v.length,start+v.length+16)))value(type,start,v,field);
  }};
  const machine=(v,after)=>Roles.theme(v)||Roles.nameLike(v)&&(/[\d-]/.test(v)||/^[A-Z]{4,}$/.test(v)&&!Lexicon.known(v)&&!/VPN|SSL|TLS|LDAP|SAML|RDP|SSH|API|DNS|DHCP|HTTP|SQL|MFA|SSO/.test(v))&&!Roles.settled(v)&&!Roles.port(v)||/^[a-z]+$/.test(v)&&!Lexicon.certain(v)&&(!Lexicon.known(v)||!Roles.thing(v))&&follows.test(after);
  const account=(v,after)=>Lexicon.name(v)&&/^[a-z]/.test(v)||!Lexicon.certain(v)&&(!Roles.settled(v)||/^[a-z]+_[a-z]+$/.test(v))&&!/^(?:ok|okay|incorrect|due|too|yet|via|same|both|via)$/i.test(v)&&(/[\d._-]/.test(v)||!Lexicon.known(v)&&(/^[a-z]/.test(v)||/^[A-Z]{5,8}$/.test(v))||/^[a-z]/.test(v)&&!/(?:ed|ing|ly|ect|ive|able|ful|less|ion|ment|ity|en)$/.test(v)&&follows.test(after));
  places('HOST',Roles.machineCue,machine,'Device in text');
  places('USER',Roles.accountCue,account,'Account in text');
  places('USER',Roles.actorCue,v=>account(v,'x')&&(/[\d._-]/.test(v)||!Lexicon.known(v)&&!/(?:ing|ed)$/i.test(v)),'Account in text');
  // Any other word for a person or a machine in front of a name: "kassier vos12".
  for(const m of text.matchAll(/(?<![\w-])([A-Za-z]{3,})[ ](?=["'`(<]?([A-Za-z][\w-]*(?:\.[\w-]+)*[\w$])(?![\w\\]|\.\w|\s*=))/g)){
   const type=Roles.identity(m[1].toLowerCase()),v=m[2],start=text.indexOf(v,m.index+m[0].length);
   if(type&&/\d/.test(v)&&!isFact(start)&&!label(v)&&(type==='USER'?account(v,'')||/^[A-Z]{1,2}\d{4,6}$/.test(v):machine(v,'')))value(type,start,v,type==='USER'?'Account in text':'Device in text');
  }
  // "session for vos12_mira", "sessie m-vos12": the form fits an account only.
  for(const m of text.matchAll(/(?<![\w-])(?:[Bb]y|[Dd]oor|[Ff]or|[Vv]oor|[Vv]an|[Ff]rom|[Aa]s|[Aa]ls|[Ww]ith|[Mm]et|[Tt]o|[Aa]an|[Ss]ession|[Ss]essie|[Oo]f)[ ]["'`(<]?([a-z][a-z\d]*[-_][a-z\d]+)(?![\w\\@-]|\.\w|\s*=)/g))if(Roles.accountLike(m[1])&&!isFact(at(m,1)))value('USER',at(m,1),m[1],'Account in text');
  places('HOST',Roles.accessCue,v=>machine(v,'x')||/^[a-z]{4,}$/.test(v)&&!Lexicon.known(v),'Device in text',true);
  // "on maple-12", "vanaf maple-12": the form has to be that of a name.
  places('HOST','\\b(?:[Oo]n|[Oo]p|[Ff]rom|[Vv]anaf|[Tt]o|[Nn]aar|[Aa]an|[Aa]t|[Vv]an|[Oo]f)',v=>/[\d-]/.test(v)&&(/[a-z]{2}/i.test(v)||Roles.coded(v))&&Roles.nameLike(v)&&(!Roles.object(v)||Roles.coded(v)&&!Roles.fixed(v))&&!Roles.port(v)&&(/\d/.test(v)||!Roles.pieces(v).every(p=>Lexicon.known(p))),'Device in text',true);
  // The form of a name, or a word that people like to give to machines, behind any word that
  // points at a place or at someone: "toegang tot otter-31-wilg", "gestart door otter_31".
  const pair=v=>/^[a-z]{3,}(?:-[a-z]{3,}){1,2}$/.test(v)&&Roles.foreign(v)&&v.split('-').some(w=>NameThemes.has(w))&&!v.split('-').some(w=>Roles.strong(w));
  const themed=v=>/^[a-z]{4,}$|^[A-Z]{4,}$/.test(v)&&NameThemes.has(v.toLowerCase());
  places('USER','\\b(?:[Bb]y|[Dd]oor|[Aa]ls?|[Aa]s|[Nn]amens)',v=>Roles.odd(v)&&!DeviceNames.kind(v)||themed(v)||Surnames.account(v),'Account in text',true);
  places('HOST','\\b(?:[Oo]n|[Oo]p|[Ff]rom|[Vv]anaf|[Tt]o|[Nn]aar|[Vv]ia|[Oo]nto|[Uu]sing|[Uu]sed|[Tt]ot|[Aa]an|[Aa]t|[Vv]an|[Mm]et|[Ww]ith|[Ff]or|[Vv]oor|[Bb]ij|[Bb]ehind|[Aa]chter|[Rr]each(?:ed)?|[Bb]ereikt?)',v=>Roles.odd(v)&&!Roles.accountLike(v)||pair(v)||themed(v),'Device in text',true);
  places('USER','\\b(?:[Ff]or|[Vv]oor|[Vv]an|[Ff]rom|[Tt]o|[Aa]an|[Nn]aar|[Mm]et|[Ww]ith|[Vv]ia|[Oo]f|[Oo]n|[Oo]p)',v=>Roles.odd(v)&&Roles.accountLike(v)||Surnames.account(v),'Account in text',true);
  // The number of an employee behind such a word, unless something is counted.
  for(const m of text.matchAll(/(?<![\w-])(?:door|als|as|namens|by)[ ](\d{5,8})(?=[ ](?:at|on|op|in|bij|from|als|as|via|to|aan|naar|is|was|for|voor|met|with|van|of)\b|[.,;)]?\s*(?:[\r\n\u2028]|$))/g))if(!Numbers.date(m[1])&&!/\b(?:\w*(?:creas|reduc|exceed|grew|grow|drop|fell|rose|divid|multipl)\w*|gestegen|gedaald|verhoogd|verlaagd|gedeeld|same|known|counted|zowel|meer|minder)[ ](?:by|door|as|als)[ ]$/i.test(text.slice(Math.max(0,m.index-24),at(m,1))))value('USER',at(m,1),m[1],'Account number');
  for(const m of text.matchAll(new RegExp('(?<![\\w.@\\\\/$%&=:-])([A-Za-z][\\w-]*(?:\\.[\\w-]+)*)(?=[ ]'+Roles.state+'\\b)','g')))if(!isFact(m.index)&&!Roles.object(m[1])&&!Roles.port(m[1])&&(Roles.theme(m[1])||!Lexicon.known(m[1])&&Roles.nameLike(m[1])&&!/^\p{Lu}\p{Ll}+$/u.test(m[1])))value('HOST',m.index,m[1],'Device in text');
  // A copy or a connection between two machines.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=:-])([A-Za-z][\w-]*(?:\.[\w-]+)*)(\s*(?:-{1,2}>|=>|==>|<->|<-)\s*)([A-Za-z][\w-]*(?:\.[\w-]+)*)(?![\w\\(]|\s*=)/g)){
   const fits=v=>(Roles.theme(v)||Roles.nameLike(v)&&!Lexicon.known(v))&&!Roles.fixed(v)&&!Roles.port(v),a=m[1],b=m[3];
   if(!isFact(m.index)&&[a,b].every(v=>fits(v)&&(/[\d._-]/.test(v)||Roles.theme(v)||/^[A-Z]{4,}$/.test(v)))){value('HOST',m.index,a,'Device in text');value('HOST',m.index+a.length+m[2].length,b,'Device in text')}
  }
  // "uitgevoerd door mbos op maple": after an account comes the machine.
  for(const m of text.matchAll(new RegExp('(?<![\\w-])'+Roles.actorCue+'[ ][\\w.$\\\\-]{2,64}[ ](?:op|on|at|from|vanaf|via)[ ]([A-Za-z][\\w-]*(?:\\.[\\w-]+)*)(?![\\w\\\\]|\\s*=\\S)','g')))if(!Lexicon.certain(m[1])&&!Roles.fixed(m[1])&&!Roles.port(m[1])&&!isFact(at(m,1)))value('HOST',at(m,1),m[1],'Device in text');
  // vCenter: "maple on host oak in cluster x". ONTAP: "[maple: mgwd: event.name:notice]".
  for(const m of text.matchAll(/(?<![\w.-])([A-Za-z][\w.-]*)( on host )([A-Za-z][\w.-]*)(?= in cluster\b| in [Dd]atacenter\b)/g)){value('HOST',m.index,m[1],'Virtual machine');value('HOST',m.index+m[1].length+m[2].length,m[3],'Virtual machine')}
  for(const m of text.matchAll(/\[([A-Za-z][\w.-]*)(?=: [\w.-]+: )/g))if(!Lexicon.certain(m[1])&&!Products.known(m[1])&&!Roles.object(m[1]))value('HOST',at(m,1),m[1],'Storage node');
  // CUPS page_log: printer, account, job, date, page, copies, billing, machine, document.
  for(const m of text.matchAll(/^\S+ ([A-Za-z][\w.-]{1,62}) \d+ \[[^\]\r\n]{10,40}\](?: (?:total )?\d+(?: \d+)?(?: \S+)? ([A-Za-z][\w.-]{1,62})(?= \S))?/gm)){value('USER',m.index+m[0].indexOf(' ')+1,m[1],'Print log');if(m[2]&&!Roles.object(m[2]))value('HOST',m.index+m[0].length-m[2].length,m[2],'Print log')}
  // "on host maple", "op werkstation maple": nothing else fits here, so any word is a name.
  for(const m of text.matchAll(/\b(?:on|from|to|at|op|van|vanaf|naar|via) (?:the |de |het )?(?:host|server|node|machine|workstation|laptop|werkstation|werkplek|computer|toestel) ([A-Za-z][\w-]*(?:\.[\w-]+)*)(?![\w=])/g)){const v=m[1];if(!Lexicon.certain(v)&&!Roles.thing(v)&&!Roles.field(v)&&!Roles.fixed(v)&&!Products.known(v)&&!Roles.port(v)&&!/(?:ed|ing|ly)$/.test(v))value('HOST',at(m,1),v,'Device in text')}
  // PostgreSQL: "(role mbos, client 192.0.2.4". And "add mbos to the group".
  for(const m of text.matchAll(/\brole ([A-Za-z_][\w.-]{1,62})(?=, client | does not exist)/g))value('USER',at(m,1),m[1],'Database role');
  for(const m of text.matchAll(/\b(?:[Aa]dd|[Rr]emove|[Vv]oeg|[Vv]erwijder) ([A-Za-z][\w.-]{1,62})(?= (?:to|from|toe aan|aan|uit) (?:the |de |het )?(?:[\w-]+ )?(?:group|groep|team|list|lijst|distribution))/g))if(!Lexicon.certain(m[1])&&!Roles.fixed(m[1]))value(/^\p{Lu}\p{Ll}/u.test(m[1])?'PERSON':'USER',at(m,1),m[1],'Account in text');
  // An account with the address it came from.
  for(const m of text.matchAll(/\b(?:by|door) ([A-Za-z][\w.$-]{1,62})(?=,? (?:from|vanaf|via|at) (?:\[?IP|\d{1,3}\.\d))/g))if(!Lexicon.certain(m[1])&&!Roles.fixed(m[1]))value('USER',at(m,1),m[1],'Account in text');
  // "by mbos12", "door p.visser": the form has to be that of an account.
  places('USER','\\b(?:[Bb]y|[Dd]oor)',v=>/[\d._-]/.test(v)&&!Roles.fixed(v)&&!Products.known(v)&&(DeviceNames.kind(v)==='account'||/^[a-z]+[._][a-z]+$/.test(v)&&!Roles.pieces(v).every(p=>Lexicon.known(p))||/^[a-z]{1,3}\d{3,6}$/i.test(v)),'Account in text',true);
  places('USER',Roles.accountCue+'[ ](?:is|was|stays|remains|blijft|wordt|heet|werd)',v=>/^[a-z]/.test(v)&&!Lexicon.certain(v)&&!Roles.fixed(v)&&(/[\d._-]/.test(v)||!Lexicon.known(v)||Lexicon.name(v)),'Account in text');
  // "bind to 192.0.2.4 as mbos failed", and "door anna |": a first name or an unknown word
  // between "by" and the end of the part.
  for(const m of text.matchAll(/\bas ([A-Za-z][\w.-]{2,40})(?= (?:failed|succeeded|rejected|denied|ok|from|via|mislukt|geslaagd)\b)/g))if(account(m[1],' from'))value('USER',at(m,1),m[1],'Account in text');
  for(const m of text.matchAll(/\b(?:by|door) ([A-Za-z][\w.-]{2,40})(?=\s*(?:[|;)\]]|[\r\n\u2028]|$))/g)){const v=m[1];if(!Lexicon.certain(v)&&!Roles.fixed(v)&&!Products.known(v)&&!Roles.port(v)&&(Lexicon.name(v)||/^[a-z]+$|^[A-Z]{5,}$/.test(v)&&!Lexicon.known(v)&&!/(?:ing|tie|heid|ment|aar|eur)$/i.test(v)))value(/^\p{Lu}\p{Ll}/u.test(v)?'PERSON':'USER',at(m,1),v,'Account in text')}
  // A machine with its port: maple-12:8443.
  for(const m of text.matchAll(/(?<![\w.\/@\\:-])([A-Za-z][\w-]*):\d{2,5}(?![\d:.])/g))if(!isFact(m.index)&&Roles.nameLike(m[1])&&/[\d-]/.test(m[1])&&!Roles.fixed(m[1])&&!Roles.port(m[1]))value('HOST',m.index,m[1],'Name with a port');
  // Actions on a machine: "please do not reboot maple25".
  places('HOST','\\b(?:[Rr]eboot|[Bb]ounce|[Ii]solate|[Ii]soleer|[Rr]eimage|[Ww]ipe|[Hh]erinstalleer)',v=>/[\d-]/.test(v)&&Roles.nameLike(v)&&!Roles.fixed(v)&&!Roles.port(v),'Device in text');
  // cron writes the account between brackets: crond[211]: (kvermond) CMD.
  for(const m of text.matchAll(/\bcrond?\[\d+\]: ?\(([\w.$-]{2,64})\)/gi))value('USER',m.index+m[0].length-1-m[1].length,m[1],'Crontab');
  // System crontab: five time fields, the account, the command. The output of who.
  for(const m of text.matchAll(/^(?:[\d*\/,-]+[ \t]+){5}([a-z_][\w.-]{1,31})(?=[ \t]+(?:\/|test |\[|cd |sh |bash |python|php|node ))/gm))value('USER',at(m,1),m[1],'Crontab');
  for(const m of text.matchAll(/^([A-Za-z_][\w.-]{0,31})(?=[ \t]+(?:pts\/\d+|tty\d+|console|:\d+)[ \t]+(?:\d{4}-\d\d|\w{3} ))/gm))value('USER',m.index,m[1],'Session list');
  for(const m of text.matchAll(/\bsu(?:\[\d+\])?: \(to ([\w.@$-]{1,64})(?=\))/g))value('USER',at(m,1),m[1],'Authentication message');
  for(const m of text.matchAll(/[$#] hostname(?: -[sf])?[ \t]*\r?\n([A-Za-z][\w.-]{1,62})(?=\r?\n|$)/g))value('HOST',at(m,1),m[1],'Command output');
  // IIS: name and site, or port, account and client.
  for(const m of text.matchAll(/(?<=[ ])([A-Za-z][\w.-]{1,62})(?= W3SVC\d+ )|(?<= W3SVC\d+ )([A-Za-z][\w.-]{1,62})(?= (?:\d{1,3}\.){3})/g))value('HOST',m.index,m[0],'Web server');
  for(const m of text.matchAll(/ - \d{2,5} ([A-Za-z][\w.\\@-]{1,62})(?= (?:\d{1,3}\.){3}\d)/g))value('USER',at(m,1),m[1],'Web server');
  // Ansible: "ok: [maple]" and "maple : ok=2 changed=0". FreeRADIUS: "Login OK: [mbos]
  // (from client maple port 1". Kubernetes events: "kubelet, maple".
  for(const m of text.matchAll(/^(?:ok|changed|failed|fatal|skipping|unreachable|rescued|ignored): \[([\w.-]+)(?=(?: -> [\w.-]+)?\])/gm))value('HOST',at(m,1),m[1],'Ansible');
  for(const m of text.matchAll(/^([A-Za-z][\w.-]*)(?=\s+: ok=\d+)/gm))value('HOST',m.index,m[1],'Ansible');
  for(const m of text.matchAll(/\bLogin (?:OK|incorrect)[^[\r\n]{0,60}: \[([^\]/\r\n]{2,64})(?=[\]/])/g))value('USER',at(m,1),m[1],'RADIUS login');
  for(const m of text.matchAll(/\(from client ([A-Za-z][\w.-]*)(?= port )/g))value('HOST',at(m,1),m[1],'RADIUS client');
  for(const m of text.matchAll(/\bkubelet, ([A-Za-z][\w.-]*)/g))value('HOST',at(m,1),m[1],'Kubernetes node');
  // The prompt of a shell, a switch or a storage system.
  for(const m of text.matchAll(/^([A-Za-z][\w.-]{1,62})(?=(?:\([\w-]+\))?(?:::\*?>|#|>) ?(?:show|event|conf|configure|enable|exit|ping|display|get|set|system|volume|network|storage|cluster|terminal|sh|write|copy|no|interface|debug|undebug|clear|reload|traceroute|ssh|request|run|edit|commit|diagnose|execute)\b)/gm))if(!Lexicon.certain(m[1])&&!Roles.fixed(m[1]))value('HOST',m.index,m[1],'Prompt');
  for(const m of text.matchAll(/(?<=^\[?)([a-z\d_][\w.-]{0,31})@([A-Za-z][\w-]{1,62})(?=(?:[: ][~/][^\s$#]*)?\]?[$#] )/gm)){value('USER',m.index,m[1],'Prompt');value('HOST',m.index+m[1].length+1,m[2],'Prompt')}
  // A machine without a domain in an address: https://maple:8443, ssh://mbos@maple/srv.
  for(const m of text.matchAll(/\b[a-z][a-z\d+.-]{1,14}:\/\/(?:[^\s/@"'<>]{1,64}@)?([A-Za-z][\w-]{1,62})(?=[:/"'\s<>)\]]|$)/g))if(!Lexicon.certain(m[1])&&!Roles.fixed(m[1])&&(Roles.nameLike(m[1])||!Roles.thing(m[1])))value('HOST',at(m,1),m[1],'Address');
  // "maple-12: gereed" at the start of a line or a list item.
  for(const m of text.matchAll(/^[ \t]*(?:[-*\u2022][ ]+)?([A-Za-z][\w-]{2,40})(?=: \S)/gm))if(shape(m[1])==='host'&&!Roles.field(m[1]))value('HOST',at(m,1),m[1],'Device name');
  // //maple/share, and the account in front of a machine or a database: mbos@maple.
  for(const m of text.matchAll(/(?<=^|[\s"'(=])\/\/([A-Za-z][\w-]*(?:\.[\w-]+)*)(?=\/[\w$])/gm))if(!Lexicon.certain(m[1]))value('HOST',at(m,1),m[1],'Share');
  for(const m of text.matchAll(/(?<![\w.%+@\/-])([A-Za-z][\w.-]{1,62})@([A-Za-z][\w-]{1,62})(?![\w-]|\.\w|@)/g)){
   if(isFact(m.index))continue;
   if(!Lexicon.certain(m[1])&&!Roles.thing(m[1])&&!Products.known(m[1]))value('USER',m.index,m[1],'Session');if(Roles.nameLike(m[2])&&/[\d-]/.test(m[2])&&!Roles.fixed(m[2]))value('HOST',at(m,2),m[2],'Session');
  }
  // A name next to its address: "maple-12 (192.0.2.4)", "192.0.2.4 (maple-12)", "a -> b".
  const ip='(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d{1,5})?(?![\\w.]*\\d)',mac='(?:[\\da-fA-F]{2}[:-]){5}[\\da-fA-F]{2}',own='([A-Za-z][\\w-]*(?:\\.[\\w-]+)*)';
  for(const m of text.matchAll(new RegExp('\\bDHCP(?:ACK|REQUEST|OFFER|DISCOVER|INFORM|RELEASE|NAK)\\b[^\\r\\n(]{0,90}\\('+own+'(?=\\))','g')))value('HOST',at(m,1),m[1],'DHCP client');
  for(const re of ['(?<![\\w.@\\\\/$%=:-])'+own+'(?=\\s*(?:\\(|\\[|->|=>|==>|<-|/)\\s*'+ip+')','(?:'+ip+'|'+mac+')\\s*(?:\\(|\\[|->|=>|==>|<-)\\s*'+own+'(?![\\w.\\\\]*[\\w(])'])
   for(const m of text.matchAll(new RegExp(re,'g'))){const start=at(m,1),v=m[1];if(isFact(start)||Roles.fixed(v)||Roles.port(v)||!(Roles.theme(v)||Roles.nameLike(v)&&(/[\d-]/.test(v)||!Lexicon.known(v))||/^[a-z]{4,}$/.test(v)&&!Lexicon.certain(v)&&!Roles.thing(v)&&!Roles.field(v)&&!Products.known(v)&&!/(?:ed|ing|ly|able|al|ive|en|er|or)$/.test(v)))continue;
    // OpenVPN writes "account/address:port", other programs write "machine/address".
    value(text[start+v.length]==='/'&&/^\/[\d.]+:\d+ /.test(text.slice(start+v.length,start+v.length+24))&&shape(v)!=='host'?'USER':'HOST',start,v,'Name next to an address')}
  // An environment, a role and a number: prd.fs.61.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&-])(?:dev|tst|test|acc|prd|prod|uat|stg|qa)\.[a-z]{2,8}\.\d{1,3}(?![\w-]|\.\w)/gi))if(!isFact(m.index))value('HOST',m.index,m[0],'Device name');
  // A machine with an underscore in front of its domain: larkspur_sw5.vermond.example.
  for(const m of text.matchAll(/(?<![\w@.\/\\-])([a-z][a-z\d]*(?:[-_][a-z\d]+)*_[a-z\d-]+)\.((?:[a-z\d](?:[a-z\d-]*[a-z\d])?\.)+[a-z]{2,12})(?![\w-]|\.\w)/g))if(DomainNames.real(m[2])&&!Roles.file(m[0])&&(m[2].includes('.')&&/\.(?:com|net|org|nl|be|de|eu|uk|lan|local|corp|internal|intern|intra|test|example|home|cloud|io)$/.test(m[2]))){value('HOST',m.index,m[1],'Device name');value('DOMAIN',m.index+m[1].length+1,m[2],'Domain name')}
  // The code of a room or a floor, which is also the name of the screen or the lock in it.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&#§-])[A-Z]{1,3}-?\d{0,2}\.\d{2,3}(?:[a-z]|-[A-Za-z]{2,10}\d{0,2})?(?![\w%-]|\.\w)/g))if(Roles.room(m[0])&&!isFact(m.index)&&!/(?:version|versie|firmware|release|build|model|type|artikel|article|section|paragraaf|formulier|form|sku|v\.?|nr\.?|rev)[ :=]{1,3}["']?$/i.test(text.slice(Math.max(0,m.index-16),m.index)))value('HOST',m.index,m[0],'Device name');
  // Serial numbers of HP that start with a digit.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&-])5C[DG][A-Z\d]{6,8}(?![\w-]|\.\w)/g))if(!isFact(m.index))value('HOST',m.index,m[0],'Device name');
  // "job @ maple" and "VM maple on oak".
  for(const m of text.matchAll(/(?<=[\w)\]] @ )([A-Za-z][\w-]*(?:\.[\w-]+)*)(?![\w=])/g))if(Roles.nameLike(m[1])&&!Roles.fixed(m[1])&&!Roles.port(m[1])&&!Lexicon.certain(m[1]))value('HOST',m.index,m[1],'Device in text');
  for(const m of text.matchAll(/\b(?:VM|vm|guest) ([A-Za-z][\w-]*) on (?:host )?([A-Za-z][\w-]*)(?![\w=])/g))if(!Lexicon.certain(m[1])&&!Lexicon.certain(m[2])&&!Roles.thing(m[2])){value('HOST',m.index+m[0].indexOf(m[1],2),m[1],'Virtual machine');value('HOST',at(m,2),m[2],'Virtual machine')}
  // A machine with its site behind a dot: gw8.del.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=-])((?:gw|sw|fw|ap|dc|fs|db|app|acc|spine|leaf|agg|dist|pe|ce|cr|rr|bng|olt|rtr|web|mail|mx|dns|ns|ntp|vpn|proxy|lb|stor|nas|esx|hv|kube|node|edge|core|print|prt|srv|ci|build|log|mon|relay|bastion|jump)\d{1,3}\.[a-z]{2,4}\d?)(?=[\s)\]"',;:!?|]|\.(?:\s|$)|$)/g))if(!isFact(m.index)&&!/\.(?:exe|dll|log|txt|xml|json|csv|conf|cfg|sh|py|js|zip|gz|img|iso|vmdk|vhdx?|yml|tmp|bak|dat|service|pid)$/.test(m[1]))value('HOST',m.index,m[1],'Device name');
  // Names people give to devices: letters that are no word, joined to a number or a role.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=?:-])[A-Za-z][\w-]{3,39}(?![\w@\\]|\.\w|-\w|\s*[=:]|["']\s*:)/g)){const k=shape(m[0]);if(!k||isFact(m.index)||!DeviceNames.strong(m[0])&&Roles.labelled(text.slice(Math.max(0,m.index-48),m.index),text.slice(m.index+m[0].length,m.index+m[0].length+24)))continue;if(k==='host')value('HOST',m.index,m[0],'Device name');else if(k==='account')value('USER',m.index,m[0],'Account name')}

  // Domain names of two or more parts with a real ending. Program and file names differ.
  const site=/(?<![\w@./\\-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|eu|nl|be|de|fr|uk|ie|lu|es|pt|it|at|ch|dk|se|no|fi|pl|cz|us|ca|au|nz|amsterdam|frl|gov|edu|local|lan|corp|internal|intern|intra|example|test))(?![\w.-]*\w|\s?\(|["']\s*:)/g;
  for(const m of text.matchAll(site))if(/^ip-\d/.test(m[1]))continue;else if(!DomainNames.shared(m[1]))value('DOMAIN',m.index,m[1],'Domain name');else technical(m.index,m.index+m[1].length);
 }
 return {each};
})();
