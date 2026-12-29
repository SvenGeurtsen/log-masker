
// Recognizes names that organizations give to devices and accounts by their build-up:
// a role or a number joined to letters that form no ordinary word.
const DeviceNames=(()=>{
 const role=/^(?:pc|laptop|lt|nb|ws|wks|srv|svr|server|dc|fs|sql|db|vm|nas|sw|fw|ap|rt|esx|prn|kiosk|desktop)$/i;
 // A role anywhere in a name of short parts: QRT-MGT-61, core-ap-6.
 const inner=/^(?:pc|lt|nb|ws|wks|srv|svr|dc|fs|sql|db|vm|nas|sw|fw|ap|rt|rtr|esx|hv|prn|prt|print|bkp|mgt|mgmt|mon|file|mail|mx|web|app|api|rds|ts|term|vpn|gw|prx|proxy|lb|dns|dhcp|ldap|log|core|edge|acc|dist|cam|plc|kvm|ups|kiosk|pos|tab|wap|wlc|san|nvr)\d*$/i;
 const plain=/^(?:sha|md|aes|rsa|win|ipv?|https?|tls|ssl|utf|iso|base|eth|ens|eno|tun|tap|wlan|vlan|vsys|port|x|v|k|m|ms|kb|mb|gb|cve|cwe|ta|t|id|uid|gid|pid|tid|log|level|ver|build|rev|page|line|step|phase|stage|type|class|event|case|inc|req|chg|prb|ritm|sctask|ticket|rule|sid|cpu|disk|part|usb|com|lpt|ntlmv|smbv|oauth|datastore|ethernet|vmnic|vmk|loopback|bond|utc|gmt|sprint|week|day|kwartaal|q|versie|version|regel|stap|fase|punt|optie|bijlage|figuur|tabel|poort|dienst|shift|tier|cat|p|s|c|a|b)$/i;
 const camel=w=>w.split(/(?<=[a-z])(?=[A-Z])/);
 const ordinary=w=>!w||plain.test(w)||Lexicon.known(w)||camel(w).length>1&&camel(w).every(x=>x.length<3||plain.test(x)||Lexicon.known(x));
 // Without a role the parts have to look like codes. tax-review-61 and WORD-61 name a rule
 // or a standard at least as often, so those only get a warning.
 const fits=(parts,last)=>{
  const words=parts.slice(0,-1).map(p=>p.replace(/\d+$/,''));
  if(parts.some(p=>inner.test(p)||role.test(p.replace(/\d+$/,''))))return true;
  if(words.some(p=>p.length>4))return false;
  return parts.length>2||!!last[1]||words[0].length<=2&&last[2].length>=4||words[0].length===3&&last[2].length>=5;
 };
 // Logs repeat the same names, so the answer is kept.
 const memory=new Map();
 function kind(token){
  let r=memory.get(token);
  if(r===undefined){r=judge(token);if(memory.size<100000)memory.set(token,r)}
  return r;
 }
 function judge(token){
  const t=token.replace(/\$$/,'');
  if(t.length<4||t.length>40||/^[\da-f]+$/i.test(t)&&!/^(?:5CD|C02)/.test(t)||!/[A-Za-z]/.test(t))return null;
  // Device names cannot contain an underscore. Service accounts often do.
  // Industrial and building systems do: PLC_HAL7_31. So do names with an environment.
  if(/^(?:PLC|HMI|SCADA|BMS|CAM|RTU|DCS|KVM|UPS|PDU|IOT|DVR|NVR|PRT|PRN|SRV|SW|FW|AP|DC|FS)_[A-Z]+\d*(?:_\d{1,3}[A-Z]?)?$/i.test(t)&&/\d/.test(t)||Roles.environment(t))return 'host';
  // A line, a hall or a room with a number: SCAN_LINE3_42, ward9-cart2, POORT2-DELFT.
  if(room.test(t)||line.test(t)||pooled.test(t)||coded.test(t)||joinedName.test(t)&&!/(?:Error|Exception|Failed|Failure|Event|Service|Policy|Rule|Profile|Job|Task|Queue|Manager|Config|Settings|Update|Agent|Status|Type|Name|Mode|Test|Client|Handler|Factory|Request|Response|Offline|Online|Down|Alert)$/.test(t))return 'host';
  // A god, a planet or a star with a number, and site-role-number: atlas41, del-file-27.
  const themed=/^([a-z]{3,})\d{1,3}$/i.exec(t);if(themed&&Roles.theme(themed[1])&&!Products.certain(themed[1]))return 'host';
  const site=/^([a-z]{2,5})-([a-z]{2,5})-\d{1,3}$/i.exec(t);if(site&&inner.test(site[2])&&!Roles.thing(site[1])&&!Products.known(site[1])&&!inner.test(site[1]))return 'host';
  // surname_initial, and host-90417.
  // A place and a number in one word: werkplaats14, receptie-pc24. A first name with a number: anna58.
  if(/^(?:[a-z]{0,10}(?:kamer|zaal|lokaal|balie|kantoor|ruimte)|kassa|loket|receptie|reception|magazijn|werkplaats|loods|expeditie|archief|kantine|keuken|lounge|lobby|apotheek|bibliotheek|warehouse|canteen|kitchen|library|pharmacy)(?:-?\d{1,3}|-(?:pc|laptop|tablet|scan|print|tv|kiosk|terminal)\d{0,3})$/.test(t))return 'host';
  if(/^(?:vdi|thin|wks|desk|lap)\d{3,5}$/i.test(t))return 'host';
  const first=/^([a-z]{4,})\d{1,4}$/.exec(t);if(first&&Lexicon.name(first[1])&&!Products.known(first[1]))return 'account';
  // A program that signs in with an account of its own.
  if(/^[a-z]{4,}(?:-[a-z]{3,})?-bot$/.test(t))return 'account';
  // A prefix for temporary, external or personal accounts in front of a name.
  const prefixed=/^(?:x|tmp|temp|ext|usr|beh|adm|svc|sa|a)[._-]([a-z]{4,})\d{0,3}$/.exec(t);if(prefixed&&!Lexicon.known(prefixed[1])&&!Products.known(prefixed[1])&&!Roles.thing(prefixed[1]))return 'account';
  const suffixed=/^([a-z]{3,})\d{0,3}[._-](?:admin|adm|ext|svc|priv|beheer|test|da|sa)$/.exec(t);if(suffixed&&(Lexicon.name(suffixed[1])||!Lexicon.known(suffixed[1])||/[._-](?:admin|adm|beheer)$/.test(t)&&!Lexicon.certain(suffixed[1]))&&!Products.known(suffixed[1])&&!Roles.thing(suffixed[1])&&!Roles.host(suffixed[1]))return 'account';
  const own=/^([a-z]{4,})_[a-z]$/.exec(t);if(own&&!ordinary(own[1])&&!Lexicon.known(own[1]))return 'account';
  if(/^(?:host|srv|svr|server|vm|pc|laptop|desktop|kassa|term|terminal)-?\d{3,6}$/i.test(t))return 'host';
  if(t.includes('_'))return /^(?:svc|sa|adm|srv)_[a-z][\w.]*$/i.test(t)?'account':null;
  // Phones and laptops get the name of their owner: Annas-iPad, MacBook-van-Anna.
  if(/^(?:[A-Z]\p{L}+s?-(?:iPhone|iPad|MacBook(?:-Pro|-Air)?|MBP|iMac|Galaxy|Pixel|Surface|ThinkPad|Laptop|PC)|MAC-[A-Z]{4,}|(?:iPhone|iPad|MacBook|MBP|iMac|Galaxy|Pixel|Surface|ThinkPad|LAPTOP|Laptop|DESKTOP|Desktop|PC)(?:-(?:van|of|von|de))?-\p{Lu}\p{L}+)$/u.test(t)&&!/-(?:Pro|Air|Mini|Plus|Max|Ultra|Studio|Go|Tab|Book|Management|Manager|Policy|Profile|Image|Client|Standard|Default|Security)$/i.test(t))return 'host';
  // Cloud machines, and names with the site behind a dot: gw8.del.
  if(/^i-[\da-f]{8}(?:[\da-f]{9})?$/.test(t))return 'host';
  // Default names: Windows setup, phones with their hardware address, serial numbers of
  // Apple, Lenovo and HP, and a short prefix with an asset number.
  if(/^(?:WIN|DESKTOP|LAPTOP)-[A-Z\d]{6,11}$/.test(t)&&/\d/.test(t)||/^(?:SEP|ATA|NPI|BRN|BRW|VGC|AN)[\dA-F]{8,12}$/.test(t)||/^(?:C02|FVF|C1M|PF|MXL|CZC|5CG|5CD|2UA|R9)[A-Z\d]{6,9}$/.test(t)&&/[A-Z]{3}|\d[A-Z]+\d/.test(t)||/^(?:NB|WS|LT|PC|SV|DT|TC|WKS|WST|LAP|DSK|NBK)\d{3,6}$/i.test(t))return 'host';
  if(/^(?:pc|ws|lt|nb|ast|asset|eq|lap|wks)-[a-z]{2,3}-\d{4,7}$/i.test(t))return 'host';
  const parts=t.split('-').filter(Boolean);
  // A device role with a number, such as hall-sw-3-a2.
  if(parts.length>2&&parts.length<6&&parts.some(p=>/^(?:sw|fw|rtr|ap|esx|esxi|srv|dc|prn|prt|hv|nas)\d*$/i.test(p))&&/\d/.test(t))return 'host';
  if(parts.length>1){
   if(parts.length>5)return null;
   if(/^(?:adm|a|t[012]|ext|svc|sa)$/i.test(parts[0])&&/^[a-z][a-z.]{2,}\d*$/i.test(parts.slice(1).join('-'))&&!ordinary(parts[1].replace(/\d+$/,'')))return 'account';
   if((role.test(parts[0])||role.test(parts.at(-1)))&&!(parts.length===2&&/^(?:server|desktop)$/i.test(parts[0])&&ordinary(parts[1])))return parts.every(p=>/^(?:sql|db|server|desktop|vm|ap)$/i.test(p))?null:'host';
   const last=/^([a-z]*)(\d{1,6})$/i.exec(parts.at(-1));
   // Letters-code-number, such as AMS-LT0231. Standards and events use ordinary words.
   if(last&&fits(parts,last)&&!parts.slice(0,-1).every(p=>ordinary(p.replace(/\d+$/,'')))&&(!last[1]||!plain.test(last[1])||role.test(last[1]))&&/^[A-Z0-9_-]+$|^[a-z0-9_-]+$/.test(t))return 'host';
   return null;
  }
  if(/^[a-z]\d{5,8}$/i.test(t))return 'account';
  // A site, a role and a number in one word: AMS2FS04.
  if(/^[A-Z]{2,5}\d{0,2}(?:DC|FS|SQL|NAS|SAN|PBX|SRV|WEB|APP|DB|ESX|HV|TS|RDS|PRN|PRT|DNS|DHCP|VPN|FW|SW|RTR|AP|MX|EXCH|WSUS|SCCM|CTX|VDI|BKP|MON)\d{2,3}$/.test(t))return 'host';
  const m=/^([a-z]{3,})(\d{1,4})$/i.exec(t);
  if(!m||ordinary(m[1])||!/^[A-Z]+$|^[a-z]+$/.test(m[1]))return null;
  // hofdc04: a site code followed by a role.
  const tail=/(?:dc|fs|srv|svr|ws|lt|pc|db|sql|vm|nas|web|app|mail|mx|exch|esx|fw|sw|prn)$/i.exec(m[1]);
  return tail&&m[1].length-tail[0].length>=2||/^vm/i.test(m[1])||/^[A-Z]+$/.test(m[1])?'host':null;
 }
 // Forms that need no support from the words around them.
 const line=/^[A-Z]{2,5}_(?:(?:LINE|LIJN|HALL?|DOCK|BLDG|GEB|UNIT|ZONE|CELL?|AREA|FLOOR|VERD|ROOM)\d+(?:_\d+)?|(?:VLEUGEL|BLOK|ETAGE|HAL|HALL|DOCK|GEBOUW|ZAAL|KAMER|LIJN|LINE|LOODS|ROOM|FLOOR|WING|BLOCK|GATE|POORT|BALIE|KASSA)_\d+)$/;
 const room=/^(?:[a-z]*(?:ward|zaal|room|kamer|lokaal|hal|balie|kantoor|gebouw|ruimte|studio|office)|lok|gang|poort|etage|floor|desk|bay|dock|gate|lane|kassa|loket|receptie|reception|magazijn|werkplaats|loods|expeditie|archief|kantine|keuken|lounge|lobby|lab|labo|atelier|garage|kelder|zolder|vleugel|warehouse|store|shop|canteen|kitchen|archive|building|wing)-?[A-Z]?\d+(?:\.\d+)?-[A-Z]{2,}\d*$/i;
 const personal=/^(?:[A-Z]\p{L}+s?-(?:iPhone|iPad|MacBook|MBP|iMac|Laptop|PC)|(?:iPhone|iPad|MacBook|MBP|iMac|MAC|Laptop|LAPTOP|DESKTOP|PC)-(?:(?:van|of|von|de)-)?\p{Lu}\p{L}{2,})$/u;
 // Machines that a pool creates by itself: runner-4f1b0c. And NODE_FILE_09.
 const pooled=/^(?:runner|worker|pool|agent|edge|node|builder|vm|host|srv|instance|gke|aks|eks|vmss)-(?=[\da-f-]*\d)(?:[\da-f]{6,12}|[\da-f]{4}-[\da-f]{4})$/,coded=/^(?:NODE|VM|APPL|APP|SRV|SERVER|HOST|SITE|LOC)_(?:[A-Z]{2,3}|FILE|MAIL|PRINT|DATA|CORE|EDGE|PROXY|BACKUP|TERM|LDAP|DHCP)_\d{1,3}$/;
 // PrintServerCentral: a machine word inside, a place or an order behind it.
 const joinedName=/^(?:[A-Z][a-z]{2,}){1,2}(?:Server|Host|Hub|Node|Box|Gate|Gateway|Store|Relay|Proxy|Router|Switch|Station|Terminal|Scanner|Printer|Machine|Desk|Core|Edge)(?:[A-Z][a-z]{2,}|\d{1,3})$/;
 // Phones with their hardware address and serial numbers of Apple, Lenovo and HP.
 const serial=/^(?:SEP|ATA|NPI|BRN|BRW|VGC|AN)[\dA-F]{8,12}$|^(?:C02|FVF|C1M|PF|MXL|CZC|5CG|5CD|2UA|R9)(?=[A-Z\d]*\d)(?=[A-Z\d]*[A-Z])[A-Z\d]{6,9}$/;
 return {kind,strong:t=>kind(t)==='host'&&(serial.test(t)||personal.test(t)||room.test(t)||line.test(t)||pooled.test(t)||coded.test(t)||joinedName.test(t)||Roles.environment(t)||/^(?:WIN|DESKTOP|LAPTOP)-[A-Z\d]{6,11}$/.test(t)||/^(?:NB|WS|LT|PC)\d{4,6}$/i.test(t))};
})();

// Endings of real domain names. Program names and namespaces share the dotted form.
const DomainNames=(()=>{
 const long=/\.(?:com|net|org|info|biz|edu|gov|mil|int|arpa|cloud|online|shop|site|store|tech|top|xyz|club|live|icu|pro|app|dev|digital|group|agency|services|solutions|support|systems|network|email|link|click|world|today|space|website|amsterdam|frl|gent|brussels|vlaanderen|local|lan|corp|internal|intern|intra|intranet|home|private|domain|ad|example|test|invalid)$/i;
 // Documentation and schema addresses that occur in every log of a product.
 const shared=/^(?:(?:schemas|login|learn|docs|support|www|update|graph|management|portal|go)\.)*(?:microsoft\.com|microsoftonline\.com|windowsupdate\.com|w3\.org|xmlsoap\.org|oasis-open\.org|ietf\.org|mitre\.org)$|^(?:[a-z0-9-]+\.)+amazonaws\.com$/i;
 const real=v=>long.test(v)||/\.[a-z]{2}$/i.test(v);
 return {real,shared:v=>shared.test(v)};
})();
