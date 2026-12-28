
// Fixed positions and phrases of log sources whose identities carry no usual field name.
// value(type,start,text,field) validates and records, technical(a,b) keeps event facts
// readable. Each rule describes a public log format, never a customer.
const SourceLayouts=(()=>{
 const at=(m,i)=>m.index+m[0].length-m[i].length;
 // Title, action and product fields explain an incident and name nobody.
 const factKey='(?:title|alert_?(?:name|title)|activity(?:_?display_?name)?|operation_?(?:name|type)?|action_?(?:type)?|event_?(?:name|type|source|category|action|simplename)?|aws_?region|region|product(?:_?name)?|vendor(?:_?name)?|provider(?:_?name)?|workload|cat_?desc|category|user_?agent|client_?app(?:_?used)?|conditional_?access_?status|trust_?type|logon_?type|status(?:_?(?:code|reason))?|sub_?status|result(?:_?type)?|reason|severity|access_?rights|signature|rule_?name|policy_?name|app(?:lication)?_?display_?name|protocol|service|subtype|type|kind)';
 const word="(?:St\\.|\\p{Lu}\\.|\\p{Lu}[\\p{L}'’-]*)",name=word+"(?:[ ](?:(?:van|de|der|den|het|'t|ter|ten|te|el|al|von|la|le|di|da)[ ]){0,3}"+word+"){1,3}";
 const shape=t=>DeviceNames.kind(t);
 const label=text=>/^\[[A-Z0-9]+_/.test(text);

 function facts(text,technical){
  for(const m of text.matchAll(new RegExp('"'+factKey+'"\\s*:\\s*(?:\\{\\s*"value"\\s*:\\s*)?"((?:[^"\\\\]|\\\\.)*)(?=")','gi')))technical(at(m,1),m.index+m[0].length);
  for(const m of text.matchAll(new RegExp('(?<![\\w"])'+factKey+'\\s*[=:]\\s*"([^"\\r\\n]*)(?=")','gi')))technical(at(m,1),m.index+m[0].length);
  // Folders and programs that exist on every system.
  for(const m of text.matchAll(/[\\/](?:Downloads|Documents|Desktop|Pictures|Music|Videos|Favorites|AppData|Roaming|Local|LocalLow|Temp|Public|Default|ProgramData|Program Files(?: \(x86\))?|Windows|System32|SysWOW64|Users|Microsoft|Common Files|tmp|var|etc|usr|bin|sbin|opt|log|home|www|html|dev|proc|root)(?=[\\/"'\s,;]|$)/g))technical(m.index+1,m.index+m[0].length);
  // Enumerated results such as LogonSuccess in a column of their own.
  for(const m of text.matchAll(/(?<=[,;\t"=|]\s?)(?:Logon|Login|SignIn|Connection|Process|File|Registry|Network|Image|Service|User|Account|Password|Policy|Email|Url|Dns|Device|Alert|Audit|Session)(?:Success(?:ful)?|Fail(?:ed|ure)?|Attempt(?:ed)?|Created?|Deleted?|Modified|Renamed|Loaded|Started|Stopped|Blocked|Allowed|Found|Request|Accepted|Changed|Added|Removed|Reset|Locked|Unlocked|Closed|Opened|Execution)+(?=["\s,;\t|]|$)/g))technical(m.index,m.index+m[0].length);
  for(const m of text.matchAll(/\b(?:TCP|UDP|NONE|HIER)_[A-Z_]+(?:\/\d{3})?|\b(?:us|eu|ap|sa|ca|me|af|il)-(?:gov-)?(?:north|south|east|west|central)(?:east|west)?-\d\b|\bMozilla\/\d[^"\r\n]*|\bMicrosoft\.[A-Z]\w+(?:\/\w+)*\/(?:read|write|delete|action|register|listKeys)(?:\/action)?/g))technical(m.index,m.index+m[0].length);
 }

 function each(text,value,put,protect,technical){
  // Names found by their build-up alone never overrule a known event fact.
  const known=[],fact=(a,b)=>{known.push([a,b]);technical(a,b)};
  facts(text,fact);known.sort((a,b)=>a[0]-b[0]);
  const isFact=at=>{let l=0,h=known.length;while(l<h){const m=(l+h)>>1;if(known[m][0]<=at)l=m+1;else h=m}for(let i=l-1;i>=0&&i>l-6;i--)if(known[i][1]>at)return true;return false};
  const run=(type,re,field,test)=>{for(const m of text.matchAll(re)){const v=['PERSON','ORG'].includes(type)?m[1]?.replace(/(?<=\p{L}{3})\.+$/u,''):m[1];if(v&&!label(v)&&!isFact(m.index+m[0].lastIndexOf(m[1]))&&(!test||test(v,m)))value(type,m.index+m[0].lastIndexOf(m[1]),v,field)}};
  const unusual=v=>!Lexicon.known(v)&&!v.split(/[-_.]/).every(p=>!p||/^\d+$/.test(p)||Lexicon.known(p));

  const escapes=LogFormats.escapes(text);
  // DOMAIN\user in running text. File paths and registry keys have more or other parts.
  for(const m of text.matchAll(/(?<![\w\\/:.%$-])([A-Za-z][\w-]{1,20}(?:\.[\w-]+)*)(\\{1,2})([A-Za-z][\w.$-]{1,63})(?![\w$-]|\.\w)/g)){
   if(/^(?:HK[A-Z_]+|NT|AUTHORITY|SERVICE|BUILTIN|System32|SysWOW64|Windows|Microsoft|Software|Program|Files|Users|x86|NULL)$/i.test(m[1])||/\.(?:exe|dll|ps1|cmd|bat|sys|log|txt|docx?|xlsx?|pdf|zip|js|vbs|lnk|ini|xml|json)$/i.test(m[3])||(m[2].length===1&&/^[nrt]/.test(m[3])&&!/^[A-Z]/.test(m[1])&&Lexicon.known(m[1])))continue;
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
  run('HOST',/\/(?:virtualMachines|servers|clusters|managedClusters|virtualMachineScaleSets)\/([^/"\s]+)/gi,'Cloud resource');
  run('IDENTIFIER',/\/(?:resourceGroups|storageAccounts|vaults|sites|workspaces|registries)\/([^/"\s]{4,})/gi,'Cloud resource',unusual);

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
  run('PERSON',new RegExp('^('+name+')(?=[ \\t]+(?:\\d{1,2}[-/]\\d{1,2}(?:[-/]\\d{2,4})?[ \\t]+)?\\d{1,2}:\\d\\d(?: [AP]M)?[ \\t]*$)','gmu'),'Chat sender');

  // Ticket fields on their own line.
  const field=(type,words)=>{for(const m of text.matchAll(new RegExp('(?:^[ \\t]*|[,;][ \\t]+)(?:'+words+')[ \\t]*:[ \\t]+([^\\r\\n\\u2028:;]{2,80}?)(?=[ \\t]*(?:$|;|,[ \\t]*[\\p{L} ]{2,24}:))','gimu')))if(!/[<>{}=]/.test(m[1]))value(type,at(m,1),m[1],'Ticket field')};
  field('PERSON','Caller|Opened by|Requested (?:by|for)|Assigned to|Reported by|Contact(?: person)?|Customer contact|Aanvrager|Aangemaakt door|Melder|Gemeld door|Contactpersoon|Toegewezen aan|Behandelaar|Naam');
  field('ORG','Company|Customer|Organi[sz]ation|Client|Bedrijf|Klant|Organisatie|Instelling');
  field('LOCATION','Location|City|Site|Locatie|Vestiging|Plaats|Woonplaats');
  field('HOST','Configuration item|CI|Affected (?:host|device|system)|Computer|Device|Hostname|Configuratie-?item|Apparaat|Systeem|Werkplek');

  // Forms of organizations that are always followed by their own name.
  run('ORG',new RegExp("\\b((?:Gemeente|Provincie|Stichting|Vereniging|Waterschap|Ministerie van|Universiteit|Hogeschool|Ziekenhuis|Coöperatie|\\p{Lu}\\p{Ll}+(?:bedrijf|kantoor|handel|centrum|stichting|school|kwekerij|makelaardij|transport|advies|techniek|bouw))[ ]"+name.replace('){1,3}','){0,3}')+')','gu'),'Organization form');
  // Personal documents carry the name of their subject.
  run('PERSON',new RegExp('\\b(?:Contract|CV|Curriculum|Resume|Salarisstrook|Loonstrook|Payslip|Dossier|Personeelsdossier|Paspoort|Passport|Beoordeling|Sollicitatie)[ _-]+('+name+')(?=[ _-]|\\.\\w{2,5}\\b)','gu'),'Personal document');

  // Letters: greeting and signature.
  run('PERSON',new RegExp('^(?:Beste|Hoi|Hallo|Dag|Hi|Hello|Dear)[ \\t]+(\\p{Lu}[\\p{L}\'’-]+(?:[ ](?:(?:van|de|der|den|ter|ten|el|al)[ ]){0,2}\\p{Lu}[\\p{L}\'’-]+){0,2})(?=[ \\t]*[,!.\\r\\n\\u2028]|$)','gmu'),'Greeting',v=>!/^(?:Team|Collega|Allen|Iedereen|All|Everyone|Colleague|Customer|Klant|Helpdesk|Support|Sir|Madam)/.test(v));
  run('PERSON',/\b(?:heer|mevrouw|mevr\.|dhr\.|mw\.|Mr\.?|Mrs\.?|Ms\.?|Dr\.?)[ \t]+((?:(?:van|de|der|den|het|'t|ter|ten|te|el|al|von)[ ]){0,3}(?:St\.[ ])?\p{Lu}[\p{L}'’-]+(?:[ ]\p{Lu}[\p{L}'’-]+)?)/gu,'Form of address',v=>!Lexicon.known(v)||Lexicon.name(v));
  run('PERSON',/(?:groet(?:en|jes)?|regards|gegroet|sincerely|wishes|dank),?[ \t]*\r?\n+[ \t]*((?:\p{Lu}\.[ ]?){1,3}(?:(?:van|de|der|den|het|'t|ter|ten|el|al)[ ]){0,3}\p{Lu}[\p{L}'’-]+|\p{Lu}[\p{L}'’-]+(?:[ ](?:(?:van|de|der|den|ter|ten|el|al)[ ]){0,2}\p{Lu}[\p{L}'’-]+){0,2})[ \t]*(?=\r?\n|$)/giu,'Signature',v=>/^\p{Lu}/u.test(v));

  // Accounts and devices named in a sentence.
  run('USER',/\b(?:[Aa]ccount|[Gg]ebruiker(?:saccount)?|[Uu]ser(?: ?[Nn]ame)?|[Ll]ogin|[Cc]reds?|[Oo]wner)[ \t]*:?[ \t]+['"]?([A-Za-z][\w.-]*[\w$])(?![\w\\=]|\s*[=(]|:\S)/g,'Account in text',v=>unusual(v)&&!/^[A-Z]\p{Ll}+$/u.test(v));
  run('USER',/\b(?:login|inlog\w*|credentials?|toegang\w*|access|account|portal|beheer\w*|ssh|rdp|vpn)\b[^\r\n\u2028:]{0,40}:[ \t]*([A-Za-z][^\s/|]{1,63})(?=[ \t]+[/|][ \t]+\S{6,})/gi,'Login pair');
  run('HOST',/\b(?:[Hh]ost|[Ss]erver|[Ll]aptop|[Ww]erkstation|[Ww]orkstation|[Cc]omputer|[Mm]achine|[Tt]oestel|[Pp][Cc]|VM|richting|towards|[Ii]solated|[Gg]eïsoleerd)(?:[ \t]*[:(][ \t]*|[ \t]+)['"]?([A-Za-z][\w-]*[\w])(?![\w\\=.]|\s*=)/g,'Device in text',v=>unusual(v)&&(/[\d-]/.test(v)||/[A-Z]{2}/.test(v)));
  // Names people give to devices: letters that are no word, joined to a number or a role.
  for(const m of text.matchAll(/(?<![\w.@\\/$%&=?:-])[A-Za-z][\w-]{3,39}(?![\w@\\]|\.\w|-\w|\s*[=:]|["']\s*:)/g)){if(isFact(m.index))continue;const k=shape(m[0]);if(k==='host')value('HOST',m.index,m[0],'Device name');else if(k==='account')value('USER',m.index,m[0],'Account name')}

  // Domain names of two or more parts with a real ending. Program and file names differ.
  const site=/(?<![\w@./\\-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|eu|nl|be|de|fr|uk|ie|lu|es|pt|it|at|ch|dk|se|no|fi|pl|cz|us|ca|au|nz|amsterdam|frl|gov|edu|local|lan|corp|internal|intern|intra|example|test))(?![\w.-]*\w|\s?\(|["']\s*:)/g;
  for(const m of text.matchAll(site))if(/^ip-\d/.test(m[1]))continue;else if(!DomainNames.shared(m[1]))value('DOMAIN',m.index,m[1],'Domain name');else technical(m.index,m.index+m[1].length);
 }
 return {each};
})();
