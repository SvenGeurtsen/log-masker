// What the place of a value says about it. A field name is read by its build-up: the last
// word tells what the value is, so lastLoggedOnUser holds an account and user_agent does
// not. Vocabulary: Windows and Sysmon event fields, Elastic Common Schema, the CEF
// dictionary, RADIUS (RFC 2865 and 2866), ServiceNow and Jira field names, and the general
// Dutch and English words for a person, a device and a technical object.
const Roles=(()=>{
 const set=s=>new Set(s.trim().split(/\s+/));
 // Someone who acts or owns.
 const user=set(`user username userid login loginname logon logonname logname account accountname acct uid gebruiker gebruikersnaam gebruikersaccount aanmeldnaam inlognaam inlogcode
  operator owner eigenaar custodian keeper assignee requester requestor aanvrager approver initiator actor principal caller author auteur editor submitter uploader analyst analist
  admin administrator beheerder technician technicus monteur employee medewerker member lid holder houder cardholder kaarthouder badgeholder pashouder reviewer melder reporter
  opr oper kassier caissier cashier chauffeur apotheker pharmacist verpleegkundige nurse docent leraar teacher behandelaar dispatcher ack uitvoerder bediener subscriber abonnee impersonator samaccount samaccountname upn nickname sudoer steward engineer inspector supervisor uname usr
  lener uitlener inlener vervanger vervanging waarnemer plaatsvervanger substitute invaller ontlener afhaler performer executor executer signatory opener closer changer deleter granter grantor grantee invoker originator registrar claimant applicant attendee participant lender borrower renter buyer seller courier packer picker clerk crew guard porter janitor cleaner librarian receptionist secretary coach
  staff personnel personeel personeelslid badge pas mdw mdwr gebr medew mechanic monteurs implementer correspondent runas logout logoff signoff signout emp empl pers collega agentid student pupil leerling cursist deelnemer bewoner huurder bezoeker chauffeur koerier inpakker magazijnmedewerker baliemedewerker telefonist planner roosteraar controleur keurmeester invoerder indiener opsteller verwerker afhandelaar goedkeurder wijziger aanmaker opvoerder registrator ontvanger afzender verzender besteller inkoper verkoper verhuurder uitgever ondertekenaar gemachtigde bevoegde dienstdoende begeleider coach mentor trainer whoami authname authuser xauth ruser luser dialin inbeller delegate gedelegeerde aanlognaam aanlogger tech installateur wachtcommandant leidinggevende afroeper indeler melders patron operative warden curator usher surveillant suppoost planner inlog paraaf initialen bemanning crewlid rijder driver bestelbezorger bezorger invaller vrijwilliger volunteer oppas tolk conrector rector conciergerie concierge schipper stuurman kapitein captain skipper lasser schilder kapper kok chef ober waiter bartender barista huismeester toezichthouder examinator corrector redacteur vertaler fotograaf analytica laborant onderzoeker researcher auditor archivaris boekhouder accountant notulist notaris juriste jurist raadslid wethouder griffier agrarier teler veehouder trader dealer signer cosigner checker countersigner arts dokter verzorger zuster portier bewaker conducteur bestuurder piloot machinist operateur bedienaar`);
 // Kinds of machines that are programs at least as often. Their field holds either one.
 const softly=set('collector sensor scanner controller broker runner agentnode instrument meetinstrument analyzer analyser meter scherm screen display monitor panel paneel kast box console hub');
 const neutral=set('label tag item object resource entity value waarde entry record kenmerk reference referentie ref asset');
 // One who does something, by the ending of the word: executor, uitlener, tekenaar. A word
 // that computing uses itself, such as counter or loader, is no person.
 const doer=w=>w.length>5&&/(?:[^e]er|[^aeo]or|eur|aar|ist|ante?|ee)$/.test(w)&&!Terms.strong(w)&&!Terms.weak(w)&&!Lexicon.certain(w)&&!/(?:meter|teller|nummer|number|filter|buffer|folder|header|timer|order|server|layer|cluster|kamer|karakter|venster|register|letter|cijfer|papier|motor|sensor|vector|sector|factor|kantoor|error|jaar|voorraad|water|power|center|centrum|fier|tector|nector|lector|jector|ductor|ulier|ister|meister|cylinder|cursor|raster|poster|banner|toner|liter|meter|adapter|charter|quarter|chapter|cover|driver|river|tier|carrier)$/.test(w);
 // Machines that carry a name of their own.
 const host=set(`host hostname computer computername machine machinename workstation werkstation workplace werkplek node nodename server servername endpoint device devicename
  toestel apparaat asset pc laptop desktop router switch firewall printer copier hypervisor vm vmname appliance sensor collector scanner terminal kiosk nas controller
  ci box rig fqdn vhost virtualhost standby broker hypervisorhost netbios machineid hostid deviceid nodeid gateway accesspoint camera bastion jumphost mainframe afdrukserver printserver ap toegangspunt concentrator deurcontroller ups replica primaire kassa till zuil lezer paslezer regelaar kar cart boordunit beamer handset runner gw agentnode
  equipment uitrusting fwnode rhost lhost headend basestation dect console wallbox roomunit pcnaam pcname jumpbox bladeserver thinclients
  instrument meetinstrument analyzer analyser meetkast meetstation bedienpost bedienpaneel bedieningspaneel werkpost paneel panel kast kastje cabinet installatie hub encoder decoder spooler booth cabine wagen truck heftruck forklift trolley slagboom turnstile tourniquet klok prikklok timeclock weegschaal weegbrug vitrine koelkast vriezer fridge freezer locker kluis automaat vending dispenser beeldscherm scherm display monitor tv projector intercom handheld handscanner pda tablet relais knooppunt uitleespunt boordcomputer omvormer inverter ketel boiler lift elevator oven kraan crane drone robot smartphone telefoontoestel thinclient chromebook wallboard narrowcaster mediaspeler plotter copyprinter labelprinter bonprinter stamper turbine dockingstation accesscontroller deurlezer pasjeslezer kaartlezer toegangslezer`);
 // One side of a connection or a copy. Often a machine, but also a program or a table.
 const side=set(`client source src destination dest dst target origin peer remote upstream downstream backend frontend station system systeem instance bron doel herkomst bestemming from to on
  sender receiver relay proxy guest cn unit emitter agent agents agenthost responder requesthost paal centrale via hop primary secondary primair secundair master slave leader follower`);
 const person=set(`person persoon fullname displayname realname voornaam achternaam firstname lastname surname givenname manager contact contactpersoon naam`);
 const org=set(`customer klant company bedrijf organisation organization organisatie opdrachtgever supplier leverancier debiteur werkgever employer klantnaam bedrijfsnaam`);
 // Things a log names that belong to no person and are no machine.
 const thing=set(`action actie activity algorithm assay bepaling recept receptuur regeling meetpunt formulier werkwijze alert analytics api app application applicatie toepassing area arg args argument arch architecture artifact artefact attachment attempt attribute
  backup balance base batch body branch browser bucket buffer build bundle bytes cache campaign candidate capability case category categorie certificate change channel kanaal check checksum chapter cipher class classification
  code codec color column command commandline comment commit component condition config configuration connection connector container content context cookie count counter country cpu criteria cron currency cursor curve cve
  data database dataset date datum day db delay department afdeling dependency deployment depth description omschrijving detail details detection diff digest direction directory disk document door driver duration duur
  edition encoding engine entry env environment omgeving epoch error event exception exchange exit exploit export expression extension
  facility factor family feature feed fetch field file filename bestand filter fingerprint firmware fix flag flags flavor flow fold folder map font form format fout framework frequency function
  gate generation geo golf hw hardware drive grade grant gpu guid handle handler hash header health hook hotfix hour id identifier image impact import index indicator info ingress input interface interfaces interval invoice iteration
  job jobs kernel key kind soort label lane language latency layer layout lease length lesson level lvl niveau library license licentie limit line regel link list lijst listener load location lock log logger logic loop
  mask match matcher media memory message msg melding bericht metadata method methode metric migration milestone mime mode model module mod modus monitor month mount
  network netwerk nonce note notice notification number nummer nr opmerking offset onderdeel onderwerp operation order os output outcome uitslag
  pack package pakket packet page pagina panel parameter param params part partition patch path pad pattern payload percent period permission phase fase phone pid pipeline plan platform plugin policy beleid pool port poort position power prefix price priority prioriteit
  procedure process proces product produkt profile profiel program programma prompt property proto protocol dport sport spt dpt provider purpose
  quality quantity quarter query queue wachtrij quota range rank rate ratio reason reden record recipe ref reference region regio register regelset registry release reply report rapport request requirement response result resultaat retention retry return revision ring risk role rol rollout root route rows rule rules ruleset run runtime
  sample scan schedule schema scheme scope score script sdk section sector secret segment sensorvalue sequence serial serie series service dienst servicename session sessie set setting severity shard share shift dienstrooster signal signature size snapshot socket software song speed stack stage standard state status step stap stream storage string style subnet suffix suite svc symbol syscall
  table tabel tag target_type task taak team technique template sjabloon tenant_type test text tekst theme thread threat ticket tier time tijd timeout timestamp title titel token tool ts topic total trace track trail transaction transport tree trigger trust ttl tunnel type besturingssysteem operatingsystem
  update upgrade url uri usage value waarde variable variant vendor verb verdict version versie view virus vlan volume vulnerability warning wave week weight widget window workflow workload worker year zone algorithmname`);
 // Words that say how a value is written, not what it is.
 const shape=set('name naam names label handle value waarde alias display full short long real original orig raw normalized normalised old new oud nieuw current previous prev huidig vorig friendly first last main local code tag identifier ref reference string str text src dst 1 2 3 4');
 const number=set('id nr no num number nummer uuid guid key');
 const done=/^(?:.{3,}ed|made|run|sent|taken|seen|given|shown|found|held|kept|paid|sold|drawn|driven|chosen|spoken|ack|approve|check|review|sign|create|close|open|assign|submit|request|handle|update|edit|delete|add|issue|release|verify|confirm|enter|scan|print|pick|pack|load|written|built|begun|ge\w{3,}[dt]|ge\w{2,}en|\w{4,}schreven|\w{4,}nomen|\w{4,}gegeven|\w{2,}(?:ge\w{2,}[dt]|ge\w{2,}en)|(?:ver|be|ont)\w{2,}[dtn]|beheerd|uitgevoerd|aangemaakt|behandeld)$/;
 // "Blocked by" and "sorted by" name a rule or a column.
 const technicalAct=/^(?:blocked|denied|allowed|caused|detected|matched|sorted|grouped|powered|filtered|limited|encrypted|superseded|indexed|partitioned|veroorzaakt|geblokkeerd|gedetecteerd|gesorteerd|gegroepeerd)$/;
 const nouns=['fwnode','gebruikersaccount','station','desk','accountnaam','account','username','gebruikersnaam','gebruiker','medewerker','beheerder','eigenaar','computer','machine','workstation','werkstation','werkplek','server','controller','gateway','router','switch','camera','scanner','sensor','terminal','regelaar','lezer','handset','systeem','system','apparaat','toestel','laptop','printer','scherm','paneel','kastje','kast','automaat','slagboom','weegschaal','klok','tablet','monitor','display','kluis','zuil','unit','host','node','device','user','login'];
 const any=x=>user.has(x)||host.has(x)||side.has(x)||person.has(x)||org.has(x)||thing.has(x)||shape.has(x)&&x.length>2||number.has(x);
 function split(key){
  const w=key.trim().replace(/([a-z\d])([A-Z])/g,'$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g,'$1 $2').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').split(/[^a-z\d]+/).filter(Boolean),out=[];
  for(const x of w){
   if(any(x)||shape.has(x)){out.push(x);continue}
   // assignedto, createdby, servernaam, bronsysteem.
   // personeelsnummer, medewerkerscode: with an s in between.
   const m=/^(\w{4,})(by|door|to|aan|naar|name|naam|id|nr|nummer|number|code|login|account)$/.exec(x)||/^(pc|vm|ap)(naam|name|nr|id)$/.exec(x);
   if(m&&m[1].endsWith('s')&&!done.test(m[1])&&(user.has(m[1].slice(0,-1))||host.has(m[1].slice(0,-1))||person.has(m[1].slice(0,-1)))){out.push(m[1].slice(0,-1),m[2]);continue}
   if(m&&(done.test(m[1])||user.has(m[1])||host.has(m[1])||side.has(m[1])||person.has(m[1])||org.has(m[1])||thing.has(m[1]))){out.push(m[1],m[2]);continue}
   // eventtype, srcuser, errorcode: two words that are both known.
   let cut=0;for(let i=3;i<=x.length-3&&!cut;i++)if(any(x.slice(0,i))&&any(x.slice(i)))cut=i;
   if(cut){out.push(x.slice(0,cut),x.slice(cut));continue}
   const n=nouns.find(k=>x.endsWith(k)&&x.length>=k.length+(k==='node'||k==='host'?2:3));
   if(n)out.push(x.slice(0,-n.length),n);else out.push(x);
  }
  return out;
 }
 const memory=new Map();
 // {type, strong} for an identity, {technical:true} for a fact, null when unknown.
 function field(key){
  if(key.length>64)return null;
  let r=memory.get(key);
  if(r===undefined){r=decide(key);if(memory.size<20000)memory.set(key,r)}
  return r;
 }
 const either1=/^(?:worker|agent|client|probe|spooler|candidate|kandidaat|member|party|partij|guest|gast)$/;
 const technical={technical:true},is=(type,strong=true)=>({type,strong}),guess={type:'USER',strong:false,guess:true};
 function decide(key){
  let w=split(key),numbered=false;const named=/^(?:name|naam)$/.test(w.at(-1)||'');
  if(!w.length||w.length>7)return null;
  if(w.length>1&&/^(?:type|soort|model|kind|aantal|number|count|num|max|min)$/.test(w[0]))return technical;
  // aan=x door=y, <van>x</van>: the value has to look like a person.
  if(w.length===1&&/^(?:aan|by|door|namens|assignee|runas|for|voor)$/.test(w[0]))return /^(?:aan|namens|for|voor)$/.test(w[0])?guess:is('USER');
  if(/^(?:over|taken|took)$/.test(w[0])&&w.at(-1)==='from')return guess;
  // Keep the last word that says what the value is.
  while(w.length>1&&(shape.has(w.at(-1))||number.has(w.at(-1)))){if(number.has(w.at(-1)))numbered=true;w=w.slice(0,-1)}
  // checkedOutBy, signed_off_by, handedOverTo: the little word belongs to the verb.
  if(w.length>2&&/^(?:by|door|to|aan|for|voor)$/.test(w.at(-1))&&/^(?:in|out|off|up|on|over|down|back|af|uit|op|terug|mee)$/.test(w.at(-2)))w=[...w.slice(0,-2),w.at(-1)];
  const head=w.at(-1),before=w.at(-2)||'';
  // uitgifte_door, approval_by: a noun for what someone did.
  if(/^(?:by|door)$/.test(head)&&/(?:gifte|ing|ie|voer|vraag|koord|vangst|name|slag|keur|roval|tion|ment|entry|request|change|review|issue|release)$/.test(before)&&before.length>4)return is('USER');
  if(/^(?:by|door)$/.test(head))return !before||done.test(before)?technicalAct.test(before)?technical:/^(?:ordered|replaced|vervangen|signed)$/.test(before)?guess:is('USER'):null;
  // Someone gets something. A copy or an export goes to a place.
  if(/^(?:to|aan|naar|for|voor)$/.test(head)&&done.test(before))return /^(?:pushed|copied|written|exported|saved|moved|synced|replicated|uploaded|routed|posted|published|streamed|restored|migrated|connected|bound|mapped|linked|attached|gekoppeld|geschreven|gekopieerd|verplaatst|geexporteerd|opgeslagen|verbonden|weggeschreven)$/.test(before)?null:is('USER');
  if(/^(?:on|op)$/.test(head)&&/^(?:installed|run|running|deployed|hosted|executed|ran|mounted|seen|geinstalleerd|uitgevoerd|gezien)$/.test(before))return is('HOST');
  if(w.length===2&&/^(?:logged|signed)$/.test(before)&&/^(?:in|on)$/.test(head)&&!named)return guess;
  // "changed-on" holds a time or a machine. The value decides.
  if(/^(?:on|op)$/.test(head)&&done.test(before))return is('HOST',false);
  // "Sign-in: x" holds an account or a time.
  if(w.length===2&&/^(?:sign|log)$/.test(before)&&/^(?:in|on)$/.test(head)&&!named||w.length===1&&/^(?:assigned|reassigned|toegewezen|issued|uitgereikt)$/.test(head))return guess;
  if(/^(?:aangemeld|ingelogd)$/.test(head)||head==='in'&&(/^(?:logged|signed)$/.test(before)||/^(?:sign|log)$/.test(before)&&named))return is('USER');
  if(/^(?:as|als)$/.test(head)&&before)return is('USER');
  if(head==='agent'&&before==='user'||/^(?:operating|file|besturings|ticket|payment)$/.test(before)&&/^(?:system|systeem)$/.test(head))return technical;
  // "Number: INC0012345" is the number of a ticket.
  if(w.length===1&&/^(?:label|tag)$/.test(head))return {technical:true,neutral:true};
  if(w.length===1&&(number.has(head)||shape.has(head)&&!side.has(head)))return /^(?:nr|no|number|nummer|code)$/.test(head)?technical:null;
  // An event source is a program. A log source is the system that sent the log.
  if(/^(?:source|bron|target|origin)$/.test(head)&&/^(?:event|error|alert|threat|package|update|image|time|data|open|power|mount|build)$/.test(before))return technical;
  if(head==='principal'&&numbered)return technical;
  if(numbered&&/^(?:client|agent|source|target|system|session|contact|principal|object)$/.test(head))return technical;
  if(/^(?:domain|domein|netbiosdomain|ntdomain|realm)$/.test(head)&&/^(?:user|account|login|logon|agent|nt|ad|windows|netbios|gebruiker|host|computer|machine|client|source|target|auth|dns|mail)$/.test(before))return is('DOMAIN');
  // db_role=x: the account of a database.
  if(/^(?:role|rol)$/.test(head)&&/^(?:db|database|pg|sql|postgres|mysql|oracle)$/.test(before))return is('USER');
  // Delegate added, logged on: x.
  if(/^(?:added|removed|toegevoegd|verwijderd|gekozen|selected)$/.test(head)&&user.has(before)&&w.length<4)return is('USER');
  // device.dns_label, host.netbios.name: the name of a machine in one system or another.
  if(/^(?:dns|netbios|fqdn|ad|sam|cn)$/.test(head)&&host.has(before))return is('HOST');
  // sessie_van, session_of: whose session it is.
  if(/^(?:van|of|from)$/.test(head)&&/^(?:sessie|session|login|logon|aanmelding)$/.test(before))return is('USER');
  if(/^(?:van|of)$/.test(head)&&host.has(before)&&w.length<4)return is('USER');
  if(/^(?:naar|to)$/.test(head)&&/^(?:doorschakelen|doorsturen|doorverbinden|overdragen|toewijzen|forward|delegate|escalate|escaleren)$/.test(before))return is('USER');
  if(/^(?:on|op|in)$/.test(head)&&/^(?:managed|beheerd|staat|draait|actief)$/.test(before))return is('HOST');
  // Login used, gebruikte login.
  // Systems touched, getroffen systemen.
  if(/^(?:used|gebruikt|involved|betrokken|touched|affected|impacted|getroffen|geraakt)$/.test(head)&&/^(?:systems?|systemen|systeem|hosts|machines|servers|devices|toestellen|apparaten)$/.test(before)||w.length===2&&/^(?:getroffen|betrokken|geraakte|affected|impacted|involved)$/.test(before)&&/^(?:systems|systemen|hosts|machines|servers|devices|toestellen|apparaten)$/.test(head))return is('HOST');
  if(w.length===1&&head==='punt')return technical;
  if(/^(?:used|gebruikt|involved|betrokken|touched|affected|impacted|getroffen|geraakt|reached|bereikt)$/.test(head)&&w.length>1)return field(w.slice(0,-1).join(' '))||(/^(?:identity|identiteit|person|persoon)$/.test(before)?guess:null);
  // Portier van dienst, guard on duty.
  if(w.length>2&&/^(?:dienst|duty|shift|wacht)$/.test(head)&&/^(?:van|on|op|of|in)$/.test(before))return field(w.slice(0,-2).join(' '));
  // userContext, beheerder_online: the last word says something about the person in front.
  if(/^(?:context|online|offline|present|actief|active|onduty|aanwezig|dienst|nu|now)$/.test(head)&&user.has(before))return is('USER');
  // A driver sits behind a wheel or in a kernel.
  if(head==='driver'&&w.length===1)return guess;
  if(user.has(head)||head.length>4&&head.endsWith('s')&&user.has(head.slice(0,-1))||head==='leden')return is('USER');
  if(host.has(head))return softly.has(head)?{type:'HOST',strong:true,soft:true}:is('HOST');
  if(org.has(head))return is('ORG');
  if(person.has(head)&&head!=='naam')return is('PERSON');
  if(head==='naam'||head==='name')return null;
  if(side.has(head))return is('HOST',false);
  // A worker is a thread or a person, a replacement a part or a person. The value decides.
  if(either1.test(head)&&w.length<3)return {technical:true,neutral:true,either:true};
  // What a record is about, without saying what kind of thing that is. The value decides.
  if(neutral.has(head))return {technical:true,neutral:true};
  if(thing.has(head)||number.has(head)||/^(?:is|has|num|max|min|total|avg)$/.test(w[0])||/^(?:ms|sec|seconds|minutes|mb|kb|gb|pct|percentage|enabled|disabled|allowed|required|supported)$/.test(head))return technical;
  return null;
 }

 // The same for the name of a field only. It adds who or what a record is about, and words
 // for one who does something. Dekker and clover end like that too, so a word in a text may
 // not be tested this way. The value has to decide.
 function about(key){
  const r=field(key);if(r||key.length>64)return r;
  const w=split(key).filter(x=>!shape.has(x)&&!number.has(x)),head=w.at(-1)||'';
  return /^(?:identity|identiteit|subject|principal|persona|who|wie|whom)$/.test(head)||doer(head)||/^(?:alias|handle|nick|nickname)$/i.test(key.trim())?guess:null;
 }
 // Does the name of a field consist of words that say what is counted or measured? A long
 // number in another field can be the number of a person.
 const counted=set(`odo volg rit ritten tram trein bus vlucht kamer lokaal tafel stoel bed doos rek vak gang baan spoor perron halte tank klep pomp motor pixel digit teller tal reiziger patient bezoek bon beurt slag tik stap ronde blok zone rij kolom cijfer punt klik hit hop page view token byte bit char word file row line cell frame kg mg km cm mm hl ml ltr liter kwh kva mhz ghz dpi fps bpm`);
 const suffix=/(?:code|stand|grootte|aantal|duur|tijd|datum|waarde|bedrag|omvang|percentage|temperatuur|snelheid|hoogte|breedte|lengte|diepte|gewicht|druk|verbruik|capaciteit|limiet|drempel|count|size|bytes|length|height|width|depth|weight|rate|speed|total|amount|offset|index)$/;
 // An alias or a handle says who someone is. On its own it counts nothing.
 const naming=/^(?:alias|handle|login|nick|name|naam|contact)$/;
 const measure=key=>{if(naming.test(split(key).at(-1)||''))return false;if(suffix.test(key.toLowerCase())&&!field(key)?.type)return true;const w=split(key),last=w.at(-1)||'',one=x=>counted.has(x)||x.endsWith('nen')&&thing.has(x.slice(0,-3))||x.endsWith('s')&&thing.has(x.slice(0,-1))||x.endsWith('id')&&thing.has(x.slice(0,-2));return w.some(one)||!!field(key)?.technical||w.length>0&&(Terms.strong(last)||Terms.weak(last)||thing.has(last)||/^(?:ts|ms|us|ns|kb|mb|gb|b|s|sec|min|max|avg|sum|rss|vsz|qps|rpm|len|off|cnt|idx|seq|ref|crc|inode|jiffies|aantal|bedrag|totaal|duur|omvang|lengte|gewicht|hoogte|breedte|stand|waarde|teller|epoch|stamp|up|down|in|out|sent|received|read|written|limiet|limit|quota|poolsize|zip|postcode|bon|kaart|order|zaak|dossier|polis|artikel|partij|kavel|pand|unit|lag|threshold|drempel|setpoint|load|speed|temp|volt|amp|watt|puls|pulse|bar|psi|lux|ppm|serial|serienummer|barcode|sku|isbn|ean|lot|charge|colli|pallet|meterstand|odometer|km|mileage)$/.test(last)||w.some(x=>/^(?:num|count|aantal|total|totaal|max|min|avg|size|bytes|time|tijd|date|datum|duration|duur)$/.test(x)))};

 // Less certain: the plural of an unknown word, and the number of something that is no person.
 // Such a field is still not explained, but there is no reason to point at it.
 const amount=key=>measure(key)||split(key).some(x=>x.length>4&&/(?:s|en)$/.test(x)&&!user.has(x.replace(/(?:s|en)$/,'')))||/(?:nummer|number|nr|no|num)$/i.test(key.replace(/[^\p{L}]+$/u,''))&&!about(key);

 // A short prefix with a code of digits and letters, or letters around a number: kx-4c1d7e,
 // qx71-204, rv204otter. Someone made it up to number an account or a machine. Prefixes that
 // number a request, a build or another thing do not count.
 const counts=/^(?:req|request|tx|txn|trx|trace|trc|span|evt|ev|event|msg|job|run|task|build|bld|commit|cmt|rev|sha|md|img|image|vol|pkg|doc|inv|ord|order|tkt|inc|chg|prb|ritm|case|ref|seq|batch|lot|ver|rel|fw|hw|sn|uuid|guid|key|tok|token|hash|crc|cve|cwe|kb|etag|nonce|salt|sig|blob|obj|rec|row|tbl|idx|part|disk|snap|bk|tmp|sess|sid|cid|mid|pid|tid|gid|corr|op|err|exc|rule|pol|cfg|tpl|v|x|ox|eth|ens|enp|eno|wlan|wlp|veth|br|tun|tap|utf|iso|rfc|tls|ssl|ip|ipv|mac|rgb|hex|bin|oct|dec|win|kv|http|https|sql|mp|h|ec|ed|page|pag|step|stap|line|regel|art|sku|zaak|dos|week|wk|kw|jan|feb|mrt|mar|apr|mei|may|jun|jul|aug|sep|okt|oct|nov|dec|mon|tue|wed|thu|fri|sat|sun|ma|di|wo|do|vr|za|zo|usd|eur|gbp|max|min|avg|num|nr|no|count|size|len|port|poort|vlan|zone|error|status|code|exit|level|type|mode|cat|class|stage|phase|fase|sha\d+|md\d)$/i;
 const madeUp=v=>{
  if(v.length<6||v.length>28||/^(?:us|eu|ap|sa|ca|me|af|il|uk|cn)-(?:gov-)?(?:north|south|east|west|central)/.test(v))return false;
  let m=/^([a-z]{1,5})[-_](?=[\da-f]*\d)(?=[\da-f]*[a-f])[\da-f]{4,8}$/i.exec(v)||/^([a-z]{2,5})[-_]\d{5,8}$/i.exec(v)||/^([A-Z]{2,5})\d{1,3}-(?=[A-Z\d]*\d)[A-Z\d]{2,5}$/.exec(v);
  if(m)return !counts.test(m[1])&&!Products.known(v);
  // qx_otter41, wmz-larkspur-12: a prefix, a word that nothing technical uses, and a number.
  m=/^([a-z]{2,4})[-_]([a-z]{4,})[-_]?\d{1,4}$/.exec(v);
  if(m)return !counts.test(m[1])&&!Terms.strong(m[1])&&!technicalWord(m[1])&&!Lexicon.small(m[1])&&!strongWord(m[2])&&!weakWord(m[2])&&!seam(m[2])&&!Products.known(v);
  // The word behind the number belongs to no vocabulary of computing or administration.
  m=/^([a-z]{1,4})\d{2,4}[-_]?([a-z]{4,})$|^([A-Z]{1,4})\d{2,4}[-_]?([A-Z]{4,})$/.exec(v);
  if(!m)return false;
  const word=(m[2]||m[4]).toLowerCase();
  return !counts.test(m[1]||m[3])&&!strongWord(word)&&!weakWord(word)&&!seam(word)&&!Products.known(v);
 };

 // A thing with a fixed place in a building, a place itself, and what tells two of them
 // apart: depot-achter, balie_scherm_2, poort_west_7, koelkast12.
 const fixture=set(`printer copier plotter beamer projector scale weegschaal weegbrug gate poort hek slagboom turnstile tourniquet desk counter balie loket kassa till kiosk zuil automaat dispenser locker lockers kluis kast cabinet safe shelf lift lifts elevator camera cam screen scherm beeldscherm display panel paneel wallboard tv trolley cart kar rolstoel bed fridge freezer koelkast vriezer vitrine oven ketel boiler pomp pump crane kraan conveyor sorter lasser silo tank vat bunker tafel werkbank weeglijn cel koelcel droger wasser mangel zaagmachine stempel brug sluis laadbrug laadklep hoogwerker hijskraan compressor generator aggregaat ventilator afzuiging luik rolluik deur mast bench bay booth rack hopper feeder furnace kiln dryer washer blender filler capper labeller wrapper palletizer chiller hatch shutter barrier bollard hoist pole tower lijnpers bandweger dolly lathe draaibank freesbank zaagtafel bindery darkroom frontdesk magazijnkast serre kas robot intercom handheld handscanner tablet laptop pc printerbox clock klok prikklok boiler omvormer inverter turbine lamp lampbord sign signage bord whiteboard speaker mixer steiger dok dock perron spoor halte laadpaal paal charger wagen bus tram truck van heftruck forklift`),
  either=set(`station unit terminal scanner reader lezer monitor sensor controller server node hub router switch gateway recorder relay relais encoder decoder meter device host box`),
  area=set(`lobby hal hall foyer entree entrance ingang uitgang gang corridor atrium depot kelder basement zolder attic magazijn stockroom storeroom warehouse opslag loods kantine canteen restaurant bar keuken kitchen expeditie mediatheek bibliotheek library leeszaal wachtkamer wachtruimte receptie reception apotheek pharmacy triage parking parkeerplaats garage wasserij laundry werkplaats workshop zaal zaaltje kamer room lokaal klas klaslokaal gymzaal sporthal gym studio lab laboratorium office kantoor bureau dak roof terras tuin garden plein ward afdelingspost poli kliniek clinic theater podium stage kleedkamer kapel aula collegezaal archief archive serverruimte technische meterkast pantry toilet portiersloge balie loket kassa gate poort dock dok perron platform pier kade quay terminal hangar stal kas werf yard fabriek plant productie verpakking packing inpak retour ontvangst werkplek werkplekken floor verdieping etage vleugel wing gebouw building site locatie`),
  sides=set(`outside inside west1 left right links rechts center centre midden mid north south east west noord zuid oost noordoost noordwest zuidoost zuidwest upper lower boven beneden onder top bottom front rear back voor achter main spare reserve backup annex annexe inner outer binnen buiten nieuw oud new old big small groot klein`);
 // larkspur_sw5, larkspur-gw2 and esx_larkspur: a word that no log uses, and a kind of machine.
 const kindOf='(?:pc|lt|ltp|nb|ws|wks|srv|svr|sw|ap|gw|fw|rtr|prt|prn|print|plc|hmi|lab|cam|tv|nas|san|kvm|ups|esx|hv|vm|host|dc|fs|sql|db|web|app|mx|dns|tel|tab|pos|kiosk|nvr|dvr|pbx|wlc|bkp|mon)',paired=new RegExp('^([a-z]{4,})[-_]'+kindOf+'\\d{1,3}$'),siteRole=new RegExp('^([a-z]{2,8})\\d{0,3}[-_]'+kindOf+'[-_]?\\d{1,3}$'),roleFirst=new RegExp('^'+kindOf+'[-_]([a-z]{4,})(?:[-_]?\\d{1,3})?$');
 const roled=v=>{const m=paired.exec(v)||roleFirst.exec(v),w=m&&m[1];return !!w&&!strongWord(w)&&!Lexicon.certain(w)&&!Terms.weak(w)&&!thing.has(w)&&!technicalWord(w)&&!seam(w)&&!Products.known(w)&&(!everyday.has(w)||paired.test(v)&&/^(?:river|stone|valley|bridge|tower|harbor|meadow|forest|island|gold|silver|storm)$/.test(w))};
 const siteWord=v=>{const m=siteRole.exec(v);if(m&&/^[a-z]{3}\d{1,3}-/.test(v)&&!counts.test(m[1]))return true;return !!m&&!counts.test(m[1])&&!strongWord(m[1])&&!technicalWord(m[1])&&!Terms.weak(m[1])&&!thing.has(m[1])&&!Lexicon.small(m[1])&&!Products.known(v)&&!(Lexicon.certain(m[1])&&m[1].length>3)};
 const ends=/^\w{3,}(?:kamer|zaal|ruimte|lokaal|hal|loods|bank|tafel|kast|machine|automaat|poort|desk|room|plaats|huis|hoek|balie|kantoor|studio|toren|kelder|scherm|printer|scanner|weegschaal|oven|pomp|lift|deur|gang)$/,hue=/^(?:blue|green|red|amber|white|black|grey|gray|yellow|orange|purple|blauw|groen|rood|geel|wit|zwart|grijs|oranje|paars|mini|midi|maxi|corner|side|hoek|hoofd|centraal|central|noordzijde|zuidzijde|eerste|tweede|first|second)$/;
 const sited=v0=>{
  // The same in capitals, and with one capital in front: POORT-RESERVE, Balie19.
  const v=/^[A-Z\d_-]+$|^[A-Z][a-z]+(?:[-_][A-Za-z]+)*[-_]?\d*$/.test(v0)?v0.toLowerCase():v0;
  if(roled(v)||siteWord(v))return true;
  if(v.length<4||v.length>32||!/^[a-z]+(?:[-_][a-z]+){0,3}(?:[-_]?\d{1,4}[a-z]?|[-_][a-z])?$/.test(v))return false;
  const m=/^([a-z]+(?:[-_][a-z]+){0,3}?)(?:[-_]?\d{1,4}[a-z]?|[-_][a-z])?$/.exec(v),number=/\d|[-_][a-z]$/.test(v);let parts=m[1].split(/[-_]/),side=false;
  while(parts.length>1&&(sides.has(parts.at(-1))||hue.test(parts.at(-1))||NameThemes.has(parts.at(-1)))){parts=parts.slice(0,-1);side=true}
  // zolder_keuken, keuken-kelder: two places joined.
  if(parts.length===2&&!number&&!side)return parts.every(w=>area.has(w)&&!Terms.strong(w)&&!technicalWord(w));
  if(!number&&!side)return false;
  // reiger-west, OTTER_LINKS_07: an animal, a plant or an object with a side.
  if(side&&parts.length===1&&NameThemes.has(parts[0]))return true;
  const last=parts.at(-1),strong=parts.slice(0,-1).some(w=>Terms.strong(w)||Lexicon.certain(w)&&!area.has(w)&&!fixture.has(w)&&!either.has(w)&&!label.has(w));
  if(/^(?:desk|counter)$/.test(last)&&/^(?:clean|clear|hot|flex|help|service|zero)$/.test(parts.at(-2)||''))return false;
  if(!fixture.has(last)&&ends.test(last)&&!strong&&!Lexicon.certain(last)&&!Terms.strong(last))return true;
  if(fixture.has(last))return !(strong&&/^(?:shelf|bed|bord|sign|van|bus|scale|gate|panel|clock|lift|desk|counter|cart)$/.test(last))&&!(!side&&parts.length===1&&/^(?:shelf|sign|scale|panel|counter|clock|bus|van|gate|lamp|pump|mixer|speaker|display|screen|box|cart)$/.test(last)&&!/^(?:gate|scale|cart|pump|speaker|display|screen|clock)[-_]?\d{2,}$/.test(v));
  if(either.has(last))return !parts.slice(0,-1).some(w=>Terms.strong(w)||technicalWord(w)&&w!=='label'||acts.has(w)&&w!=='pick')&&(parts.length>1||/\d/.test(v)&&!/^(?:node|unit|box|hub|device|host|server|switch|router|controller|meter|relay)[-_]?\d$/.test(v));
  // silo_vul_b, brug_weeg_west: a thing in front, what it does behind it.
  if(parts.length>1&&fixture.has(parts[0])&&(side||number)&&parts.slice(1).every(w=>!technicalWord(w)&&!Terms.strong(w)&&!acts.has(w)&&!thing.has(w)&&!Terms.weak(w)&&!Lexicon.certain(w)))return !/^(?:shelf|bed|bord|sign|van|bus|scale|gate|panel|clock|lift|desk|counter|cart|door|deur|bench|rack|bay|cel|tank)$/.test(parts[0])||side||v.includes('_');
  // A place with a side: depot-achter. With a number only when nothing technical is in it.
  if(area.has(parts[0]))return (side||parts.length>1||!/^(?:stage|site|plant|platform|bar|hall|room|floor|terminal|bureau|office|studio|productie|retour|ontvangst|opslag|archief|archive|locatie|dock|pier)$/.test(parts[0]))&&parts.slice(1).every(w=>!technicalWord(w)&&!Terms.strong(w)&&!acts.has(w)&&!thing.has(w)&&!Terms.weak(w))&&!(parts[0]==='stage'||parts[0]==='archive'||parts[0]==='archief'||parts[0]==='productie'||parts[0]==='retour'&&number&&!side);
  return false;
 };
 // The code of a room or a floor: B3.041, C-2.17, HK4.12, BG.07, V2-R114.
 const roomed=/^(?:zaal|kamer|room|rm|lokaal|lok|hal|hall|kelder|kantoor|office|k|r)[-_]?[a-z]?\d{1,2}[.-]\d{2,3}[a-z]?$|^(?:vloer|floor|fl|verd|verdieping|etage|wing|vleugel|blok|block|geb|gebouw|bldg)[-_]?[a-z\d]{1,3}[-_](?:r|rm|k|kamer|room|z|zaal)?\d{2,3}$|^(?:lok|zaal|kamer|room|rm)[-_]?\d{3}[a-z]?$/i;
 const room=v=>/^[A-Z]{1,2}\d{1,2}\.\d{2,3}-[A-Za-z]{2,10}\d{0,2}$/.test(v)&&!/^(?:V|R)\d+\.\d+-(?:rc|beta|alpha|sp|build|final|snapshot|release)\d*$/i.test(v)||/^FL\d{1,2}-[A-Z]{3,}-\d{1,3}$/.test(v)||roomed.test(v)||/^[A-Z]{1,3}-?\d{1,2}\.\d{2,3}[a-z]?$/.test(v)&&!/^(?:V|R|SP|CU|TLS|SSL|HTTP|SMB|FW|OS|RC|SDK|API|DB|PHP|IE|NET|UTF|ISO|EN|NEN|IP|PH|EUR|USD|GBP|KB|MB|GB|TB|MS|KW|KG|CM|MM|KM|HZ)-?\d/.test(v)||/^(?:BG|KLD|SOU|ZLD|GF|LG|UG|DG|EG|OG)\.\d{2,3}$/.test(v)||/^[A-Z]{1,2}\d{1,2}-(?:R|K|Z|Q|B|C|D|E|F|G|H|L|M|N|P)[A-Z]?\d{3}$/.test(v)&&!Products.known(v);
 // Forms that somebody gave to a machine or an account to tell it apart.
 const formed=v=>madeUp(v)||sited(v)||room(v);
 // The label on a machine: capitals with a number, letters around digits, a short prefix with
 // hexadecimal digits right behind it.
 const asset=v=>(/^[A-Z]{2,4}\d{1,4}[A-Z]{1,4}\d{0,4}$/.test(v)&&v.length>4&&!/^(?:UTF|WPA|L2TP|K8S|E1000|RS\d|TLS|SSL|MP\d|HL7|SHA|MD5|AES|RSA|HTTP|IPV|WS\d|SAS\d|USB\d|PCI|DDR|LTE|GSM|EAP|MSCHAP|CR80|A4|M12|NTLM|SMB)/.test(v)||/^[A-Z]{2,3}-?\d{4,6}$/.test(v)||/^[A-Z]{4,6}-?\d{3,5}$/.test(v)&&!Lexicon.known(v.replace(/[-\d]+$/,''))&&!Terms.strong(v.replace(/[-\d]+$/,'').toLowerCase())||/^[A-Z]{3}\d{2}[A-Z]\d{1,2}$/.test(v)||/^[A-Z]\d{1,2}[A-Z]{2,3}\d{2,4}$/.test(v)&&!/^(?:Q\dFY|S7|H\dN|T\dSQL)/.test(v)||/^[A-Z]\d{1,2}-\d{3}$/.test(v)||/^[A-Z]{2,5}(?:SW|SRV|PRT|PRN|FW|CAM|TEL|AP|DC|FS|NAS|NVR|UPS|KVM)\d{2,3}$/.test(v)||/^[a-z]{2,3}(?=[\da-f]*\d[\da-f]*\d)(?=[\da-f]*[a-f])[\da-f]{4,6}$/.test(v)&&!/^[\da-f]+$/.test(v)&&!/^(?:sha|md|id|ip|mac|utf|iso|ec|rc|kv|px|hz)/.test(v))&&!Products.known(v)&&!/^(?:AH|BC|CS|TS|NU|LNK|MSB|KB|SN|PO|SO|NR|NO|ID|EUR|USD|GBP|INV|ORD|REQ|INC|CHG|SR|WO|RMA|TKT|CVE|ORA|SQL|ERR|BR|RC|EC|UTF|ISO|CP|ART|SKU|DOC|REF|LOT|BAT)\d/.test(v);

 // A field for signing in holds an account, also when it is called run_backup.
 const login=key=>{const w=split(key).filter(x=>!shape.has(x)&&!number.has(x)&&!/^(?:db|used|current|gebruikt|van|of|added|removed)$/.test(x)),last=w.at(-1)||'';return w.length<4&&(/^(?:user|username|userid|login|loginname|logon|logonname|logname|account|accountname|acct|aanmeldnaam|aanlognaam|inlognaam|inlog|gebruiker|gebruikersnaam|gebruikersaccount|whoami|authuser|xauth|ruser|dialin|inbeller|samaccount|samaccountname|upn|uname|usr|principal|authname|role)$/.test(last)||/^(?:sessie|session)$/.test(last)&&/(?:van|of)$/i.test(key)||/^aangemeld als|^logged ?(?:in|on) as/i.test(key.replace(/[_-]/g,' ')))};

 // Could a field with an unknown name hold the number of a person? Not when it is an ordinary
 // word of English, a participle, an abbreviation or a Dutch noun for something that happens.
 const personal=key=>{
  if(about(key)?.type==='USER'||naming.test(split(key).at(-1)||'')&&split(key).length===1)return true;
  if(amount(key))return false;
  const w=split(key),last=w.at(-1)||'';
  return last.length>4&&/[aeiouy]/.test(last)&&w.length<4&&!w.some(x=>IC.isWord(x)||Lexicon.known(x)||Terms.strong(x)||Terms.weak(x))&&!/(?:ed|ing|ion|ment|ness|ity|age|ance|ence|ure|al|ive|ate|heid|tie|teit|schap|sel|getal|slot|tijd|duur|roep|beurt|orde|recht|punt|plaats|soort|vorm|deel|stuk|maat|cijfer|gang|stroom|kracht|last|lading|voorraad|tegoed|korting|prijs|boete|kosten|som|saldo)$/.test(last)&&!/^(?:ge|ver|be|ont|her|uitge|inge|aange|afge|opge|toege|overge|doorge|terugge)\w{2,}(?:[dt]|en)$/.test(last);
 };

 // The last word of a compound tells what it is: update-ring-3 is a ring, fs-ams-3 no ring.
 const product=/^(?:windows|win|wifi|bitlocker|defender|cis|stig|glibc|libc|systemd|bind|sqlite|curl|sudo|bash|zlib|libssl|ntp|ntpsec|chrony|cups|samba|krb|kerberos|grub|dbus|polkit|gnutls|git|httpd|haproxy|squid|postfix|dovecot|exim|sendmail|openldap|openvpn|openwrt|rsync|wireguard|strongswan|veeam|fw|fos|asa|ftd|chrome|firefox|edge|teams|outlook|ubuntu|debian|rhel|centos|rocky|alma|fedora|macos|ios|ipados|android|kernel|linux|office|exchange|sharepoint|dotnet|java|jdk|jre|node|nodejs|python|php|perl|ruby|go|rust|openssl|openssh|nginx|apache|tomcat|mysql|mariadb|postgres|postgresql|mssql|oracle|redis|kafka|docker|containerd|k8s|kubernetes|esxi|vsphere|vmware|panos|pan|fortios|junos|nxos|kb|ms|sha|md|aes|rsa|ecdsa|ecdhe|dhe|tls|ssl|smb|ldap|ntlm|http|ipv|cve|cwe|rfc|iso|iec|nen|utf|x|v|ver|rel|rev|rc|lts|utc|gmt|cet|cest|us|eu|ap|sa|ca|me|af|il|eth|ens|eno|enp|wlan|wlp|tun|tap|veth|bond|br|vlan|vsys|vmnic|vmk|lo|ge|xe|et|gi|te|fa|port|ethernet|tty|pts|com|lpt|usb|sda|sdb|nvme|cpu|gpu|dimm|raid|lun|disk)$/i;
 const acts=set(`sync scrub cleanup vacuum reindex rebuild restore replication failover rollover rollup rotate rotation purge prune dump load loader reload copy move clean verify validate vacuuming compact compaction merge migration migrate deploy deployment publish push pull upload download
  import export convert transform archive archiving offload onboarding offboarding refresh renew renewal reboot restart shutdown startup wakeup warmup heartbeat poll poller ping probe crawl crawler harvest audit report reports reporting
  candidate panic screen surface attack storm flood spike burst outage incident request response reset timeout retry depth size count day days hour hours minute month quarter friday monday tuesday number point points
  allow deny block permit bypass split strict default balanced hardened passive inbound outbound mode gen low medium high prod production staging test testing dev acceptance accept
  dim fact staging landing raw curated stream events clicks orders letter letters backlog inbox outbox ingress egress retention
  auth authentication authorization login logon signin sso mfa otp radius saml oauth handshake negotiation
  travel phishing malware ransomware spam bruteforce scanning sweep beaconing exfiltration tunneling
  pol rev posting fifo lifo mutations mutaties banner consolidate provision decommission harden enforce reconcile normalize aggregate estate quarter
  qos mgmt dlp iban dmz lan wan guest voip voice nat waf sqli xss ids ips geo acl scheduler reader writer watcher discovery prio pending raw quorum graph chain std
  cutover weekend pilot programma programme tranche ronde sluitronde hypercare golive kickoff sprint uat canary smoke soak groep release releases tarief inventarisatie migratie uitrol
  incr incremental differential full otlp review lockdown shipper sandbox limit limits only contacts duplex rollup collector main close drill lookup resolver rename dedupe enrich notify notification reminder digest summary snapshot rounds campaign survey intake triage escalation handover checkout payment payments invoice invoices ledger stock pricing discount catalog onboarding
  baseline benchmark standard guideline control controls requirement edition preview nightly weekly daily hourly monthly yearly bookworm noble jammy focal backports`);
 const lead=/^(?:allow|deny|permit|block|drop|reject|outbound|inbound|cleanup|quarantine|split|rotate|sync|copy|patch|update|nightly|weekly|daily|hourly|monthly|retention|geo|acl|snat|dnat|nat|waf|ids|ips|dlp|mfa|require|disable|enable|no|baseline|build|release|hotfix|sku|doc|form|lot|prj|proj|sla|kpi|spec|std|zaak|besluit|decom)$/;
 const pieces=v=>v.split(/[-_.\s/]+|(?<=[a-z])(?=[A-Z])|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])/).filter(Boolean);
 // Is a compound a name for a rule, job, release or protocol? 2: its form proves it, a
 // protocol or a version for instance. true: one of its words is the name of such a thing.
 const compound=new Map();
 function object(v){
  let r=compound.get(v);
  if(r===undefined){r=judge(v);if(compound.size<50000)compound.set(v,r)}
  return !!r;
 }
 // A role, an environment and a number make a machine: web-prd-71.
 const environment=/^(?:[a-z]{2,8}[-_])?(?:web|www|app|api|db|sql|mq|cache|proxy|mail|mx|smtp|ftp|file|fs|print|auth|sso|ldap|dc|dns|vpn|gw|fw|lb|git|ci|build|log|mon|monitor|search|es|kafka|redis|backup|bkp|storage|nas|front|frontend|back|backend|portal|shop|crm|erp|hr|bi|etl|job|batch|srv|server|vm|node|host|k8s|jump|bastion)[-_]?(?:prd|prod|acc|acpt|tst|test|dev|uat|stg|staging|ota|dr|lab|qa)[-_]?\d{1,3}[a-z]?$|^(?:dev|tst|test|acc|prd|prod|uat|stg|qa)(?:_[a-z]{2,5}_|\.[a-z]{2,8}\.|-(?:web|app|api|db|sql|mail|file|fs|dc|print|prn|proxy|vpn|gw|fw|sw|mon|bkp|srv|term|ts|rds|ldap|dns|ntp|log|build|ci|nas|cache|mq)-)\d{1,3}$/i;
 function judge(v){
  if(madeUp(v)||room(v)||sited(v)||asset(v))return false;
  if(/^(?:X|ED|CURVE)-?(?:25519|448)(?![a-z\d])/i.test(v))return 2;
  if(DeviceNames.strong(v)||DeviceNames.kind(v)==='account'||environment.test(v)||/^(?:plc|hmi|scada|bms|cam|rtu|prt|prn|srv|sw|fw|ap|dc|fs)_[a-z]+_?\d/i.test(v)||/^(?:svc|sa|adm|admin|srv|beh|ext|usr)[-_.][a-z]/i.test(v))return false;
  if(Products.known(v))return 2;
  // A release (app-7.2.4-beta), a year (budget-2026) or a week (billrun-kw11).
  if(/^[a-z][a-z-]*-v?\d+\.\d+/i.test(v)||/[-_.](?:beta|alpha|rc|snapshot|final|preview)[.\d]*$/i.test(v)||/[-_](?:19|20)\d\d$/.test(v)||/[-_](?:kw|wk|w|q|h)[-_]?\d{1,2}$/i.test(v))return 2;
  // A program that passes messages on: xml-bridge, dns-shim.
  if(/[-_](?:bridge|proxy|shim|adapter|connector|engine|sidecar|broker|worker|daemon|service|exporter|operator|controller|webhook|pipeline|loader|watcher)$/i.test(v)&&!/\d$/.test(v))return pieces(v).slice(0,-1).every(w=>w.length<5||fixedWord(w.toLowerCase()))?2:true;
  // Protocols and ciphers: NTLMv2, TLSv1.3, EAP-TTLS, X25519.
  if(/^(?:IKE|NTLM|TLS|DTLS|SSL|SMB|SNMP|LDAPS?|SAML|OAuth|OIDC|EAP|PEAP|HTTP|HTTPS|SSH|SFTP|FTP|RDP|NFS|DNS|DNSSEC|DKIM|SPF|DMARC|WPA|WEP|TKIP|CCMP|IPSEC|ESP|AH|GRE|BGP|OSPF|LACP|STP|QUIC|HMAC|CHACHA|POLY|CURVE|ED(?=25519|448)|X(?=25519|448|509))(?:v?[\d._]*|[-_].*)$/i.test(v)&&!/-\d*[a-z]{3,}\d{2,}$/.test(v))return 2;
  let words=pieces(v).filter(p=>/[a-z]{2}/i.test(p)).map(p=>p.toLowerCase());
  // A region at the end says nothing about the kind.
  if(words.length>2&&/^(?:eu|us|nl|uk|de|be|emea|apac)$/.test(words.at(-1)))words=words.slice(0,-1);
  // One or two letters with a number is an employee or asset number.
  if(!words.length)return !/^[a-z]{1,2}-?\d{4,}$/i.test(v);
  const one=w=>w!=='ts'&&thing.has(w)||acts.has(w)||w.endsWith('s')&&w.length>4&&(thing.has(w.slice(0,-1))||acts.has(w.slice(0,-1)));
  // An action or a kind of object in front, or "from-to": block-list, rule_guest_4, lan-to-dmz.
  if(words.length>1&&(lead.test(words[0])||label.has(words[0])&&!host.has(words[0])&&!/^(?:group|key|list|index|port|service|services|worker)$/.test(words[0]))&&!host.has(words.at(-1)))return true;
  if(words.length>1&&/^[A-Z\d_-]+$/.test(v)&&words.some(w=>/^(?:pol|rev|sku|sop|proc|spec|std)$/.test(w)))return true;
  // Three words of which two are things or actions: port-scan-thr-200.
  if(words.length>2&&words.filter(one).length>1&&!words.some(w=>host.has(w)))return true;
  if(/[-_](?:to|vs)[-_]/i.test(v)&&words.length>2||/^(?:sp|cu|kb|rc|ga|prio)\d/i.test(v))return true;
  if(words.length===1&&/\d/.test(v)&&side.has(words[0])&&!/^(?:relay|proxy|station|unit|system|client|instance)$/.test(words[0]))return true;
  const first=(/^[a-z]+/i.exec(v)||[''])[0].toLowerCase();
  if(product.test(first)&&!/^(?:node|port|disk|pan|go|me|br|te|et|fa|sa|ap|win|ca|br|ge|x|c|v|ed|fw|git|edge|us|eu|af|il|ms|com|lo|te|gi)$/.test(first))return true;
  // Nothing but ordinary words, and one of them is an action or a kind of object.
  if(words.length>1&&words.every(w=>Lexicon.known(w))&&words.some(one)&&!host.has(words.at(-1))&&!machine.test(words.at(-1))&&!machine.test(words[0]))return true;
  return words.length>1||/\d/.test(v)?one(words.at(-1))&&!machine.test(words.at(-1)):thing.has(words[0]);
 }
 // Words for things that only exist in a log or a program. At the end of a compound, or in
 // front of it, they say what it is. Words such as map, line, key, day and gate also name
 // places and things outside a computer, so on their own they prove nothing.
 const made=set(`item items entry entries object objects element elements segment segments section sections job jobs task tasks taak taken rule rules regel regels policy policies beleid profile profiles profiel process processes proces service services dienst queue queues wachtrij template templates sjabloon
  package packages pakket pakketten patch patches release releases version versie build builds pipeline workflow channel topic module modules plugin script scripts signature driver library kernel protocol firmware hotfix
  config configuration setting settings option parameter group groep role rol report rapport backup restore alert alerts alarm check scan schedule scheduler update upgrade error errors fout warning exception code codes status level niveau
  count counter size mode type class category categorie reason reden state limit rate ratio timeout threshold interval latency elapsed retry attempt priority severity score window offset version sync job import export audit cleanup rollout migration deploy deployment
  test request response token session cache buffer index table schema dataset database metric query trigger playbook baseline campaign connector container component certificate event events flag filter ruleset`);
 // Words of the log vocabulary that are at least as common outside a computer. Many of them
 // turn up in names for machines, places and accounts.
 const everyday=set(`cloud mist gold silver bronze platinum premium basic area bank base block body branch bridge button camera card case cell chain channel chapter chart child clock close column cookie copy cover crawl crown curve day deck desk dim direction door drill drive echo edge element estate face farm feather feed fence field flag flash flood flow fold folder
  font form frame front gate golf grade grain grant graph grid group guest hall hand harvest hat head hill hook hour house image iron island kernel key lamp land landing lane layer leaf ledger letter light line link load lock map march mark mask match medium meter milestone mine mirror mode month mount mouse nest net note orders outside pack pad page paper park part patch path peak pen
  pipe place plan plane plant plate point pool port post power press prints raw record region reader relay ribbon ring river road rock roll root rope round rounds route row sail sample sand scale scope screen script seal season sector seed shade shape share sheet shell shield shift ship shop shore side signal site sleep snap song spike split sport spring spray stage stand star steam stem step stock stone storm story stream street string style summer surface sweep swing table tail tape thread tide tier tile time timer
  top torch tower track trail train tree trigger trunk tunnel turn valley view wall watch watcher water wave way week weekend weight wheel wind window wing winter wire wood word work writer yard year zone dag nacht week maand jaar deur kaart lijn pad poort regio sleutel stroom veld venster zone`);
 const plural=f=>w=>f(w)||w.length>4&&w.endsWith('s')&&(f(w.slice(0,-1))||w.endsWith('ies')&&f(w.slice(0,-3)+'y'));
 const technicalWord=plural(w=>!everyday.has(w)&&(thing.has(w)||acts.has(w)||label.has(w)||made.has(w))||made.has(w)&&!/^(?:channel|patch|group|script|mode|index|flag|table|trigger|kernel)$/.test(w));
 const fixedWord=w=>thing.has(w)||acts.has(w)||label.has(w)||made.has(w)||Lexicon.certain(w)||Products.certain(w)||/^(?:max|min|avg|num|http|https|tcp|udp|dns|cpu|gpu|ram|ssl|tls|api|url|uri|xml|json|csv|sql|vpn|ssh|ldap|smtp|imap|pop|ftp|nfs|smb|rpc|ntp|ups|usb|led|lcd|pdf|eof|fifo|auto|multi|pre|post|sub|non|anti|cross|inter)$/.test(w)||w.length>4&&w.endsWith('s')&&(thing.has(w.slice(0,-1))||acts.has(w.slice(0,-1))||Lexicon.certain(w.slice(0,-1)));
 // Is a compound a technical name for sure? Every word belongs to the vocabulary of logs,
 // or the compound says itself that it is a job, a rule or a state. Without that certainty
 // the place decides, and in a place that says nothing the reviewer does.
 const certainty=new Map();
 function fixed(v){
  let r=certainty.get(v);
  if(r===undefined){r=sure(v);if(certainty.size<50000)certainty.set(v,r)}
  return r;
 }
 function sure(v){
  if(madeUp(v)||room(v)||sited(v)||asset(v))return false;
  if(Products.known(v))return true;
  const made1=/^([a-z]{4,})[-_]?\d+$/i.exec(v);if(made1&&made.has(made1[1].toLowerCase())&&!everyday.has(made1[1].toLowerCase())&&!machine.test(made1[1]))return true;
  if(/[-_.]v\d{1,2}$/.test(v))return true;
  if(!object(v))return false;
  if(compound.get(v)===2||judge(v)===2)return true;
  const words=pieces(v).filter(p=>/[a-z]{2}/i.test(p)).map(p=>p.toLowerCase());
  // Letters and digits without a word: v2, h264, x509. Longer ones can be an asset code.
  // r12u07 is a place in a rack.
  if(!words.length)return v.replace(/[^a-z\d]/gi,'').length<6&&!/^[a-z]\d{1,2}[a-z]\d{2}$/i.test(v)||/^v?\d+(?:[.\-_]\d+)*[a-z]?$/i.test(v);
  // print-station-23: the last word is a machine.
  if(words.length>1&&/\d$/.test(v)&&/^(?:station|terminal|printer|scanner|server|client|router|switch|camera|sensor|kiosk|laptop|desktop|workstation|host|node|room|desk)$/.test(words.at(-1)))return false;
  if(words.every(fixedWord))return words.some(technicalWord);
  if(words.length>2&&words.filter(technicalWord).length>1)return true;
  return made.has(words[0])||made.has(words.at(-1))||lead.test(words[0])||/^[a-z][a-z-]*-v?\d+\.\d+/i.test(v);
 }
 // Do the words of a compound say that it names a rule, a job, a metric or a table? Every
 // word belongs to computing or administration and at least one of them hardly occurs outside
 // it: packet-loss-7, retryqueue12. tile-hook-7 has two such words, but both name things too.
 const strongWord=w=>technicalWord(w)||Terms.strong(w)||acts.has(w)&&!everyday.has(w)&&!Terms.weak(w)||Lexicon.certain(w)&&!Lexicon.small(w)&&!everyday.has(w)&&!Terms.weak(w)&&!host.has(w)&&!user.has(w)&&!side.has(w);
 const weakWord=w=>w.length<3||everyday.has(w)||Terms.weak(w)||thing.has(w)||acts.has(w)||host.has(w)||side.has(w)||user.has(w)||shape.has(w)||Lexicon.small(w)||Lexicon.certain(w)||/^(?:tbl|vw|idx|cfg|pct|sec|usp|ddl|etl|cpu|gpu|ram|api|sql|xml|csv|pdf|avg|min|max|num|cnt|err|msg|req|res|cmd|dir|tmp|bin|lib|src|dst|len|pos|sys|ext|pre|sub|std|usr|adm|svc|exe|dll|log|txt|json|yaml|conf|ini|lun|vol|seq|gen|dim|avd|pkg|grp|rpt|ref|rev|ver|lib|pwr|psu|fan|cam|kvm|ups|sig|thr|gfs|kyc|otp|mfa|sso|ops|dba|noc|soc|bcp|drp|sla|erp|crm|bi|hr|btw|bv|nv)$/.test(w);
 const seams=new Map();
 // Two words written together. The parts, or null.
 function seam(w){
  let r=seams.get(w);if(r!==undefined)return r;
  r=null;
  if(w.length>6&&!strongWord(w)&&!weakWord(w))for(let i=3;i<=w.length-3&&!r;i++){const a=w.slice(0,i),b=w.slice(i);if((a.length>3||b.length>3)&&(strongWord(a)||weakWord(a))&&(strongWord(b)||weakWord(b))&&(strongWord(a)||strongWord(b)))r=[a,b]}
  if(seams.size<50000)seams.set(w,r);return r;
 }
 // The name of a file or a program, and of a metric with its unit: import.log, wait_seconds.
 const file=v=>/\.(?:exe|dll|sys|ps1|psm1|cmd|bat|sh|py|js|ts|rb|pl|log|txt|xml|json|jsonl|yaml|yml|toml|csv|tsv|conf|cfg|ini|dat|db|bak|tmp|lock|pid|sock|zip|gz|tgz|tar|7z|iso|img|msi|cab|jar|war|pdf|docx?|xlsx?|pptx?|odt|ods|odp|rtf|md|svg|png|jpe?g|gif|bmp|webp|mp[34]|wav|pcap|pcapng|evtx|dmp|eml|msg|wim|ova|ovf|vhdx?|vmdk|tiff?|gpx|kml|geojson|parquet|avro|orc|idx|ods|dbf|mdb|accdb|xlsm|dotx|potx|odg|vsdx?|dwg|dxf|stl|step|ics|vcf|pem|crt|cer|key|pfx|p12|csr|jks|deb|rpm|apk|ipa|dmg|pkg|whl|gem|nupkg|class|dex|so|dylib|lib|obj|map|lst|out|err|trace|dump|swp|old|orig|patch|diff|rules|template|tmpl|j2|tpl|srt|vtt|flac|ogg|aac|m4a|avi|mkv|mov|webm|psd|ai|eps|indd|woff2?|ttf|otf|html?|php|aspx?|jsp|css|sql|cs|java|kt|go|rs|vb|cpp|hpp|swift|scala|lua|pas|asm|sln|csproj|vbproj|gradle|cmake|proto|graphql|tf|hcl|ipynb|rmd|sas|spss|do|service|socket|timer|target|mount)$/i.test(v);
 const unit=/^[a-z][a-z\d]*(?:[_.][a-z\d]+)*[_.](?:ms|msec|sec|secs|seconds|minutes|hours|bytes|kb|mb|gb|kbps|mbps|pct|percent|ppm|rpm|rms|kwh|kw|bar|mbar|psi|celsius|volt|volts|amps|watt|watts|hz|khz|mhz|ghz|db|dbm|lufs|min|max|avg|sum|cnt|count|total|ratio|rate|p\d\d)$/;
 const place=/^(?:station|terminal|printer|scanner|server|client|router|switch|camera|sensor|kiosk|laptop|desktop|workstation|host|node|room|desk|hall|line|balie|kassa|loket|kamer|zaal|hal|lijn|gate|dock)$/;
 const termed=new Map();
 function term(v){
  let r=termed.get(v);
  if(r===undefined){r=built(v);if(termed.size<50000)termed.set(v,r)}
  return r;
 }
 // Words for a state, a moment, an amount or an act. Two words of the vocabulary with one of
 // these at the end name something technical: time-slot-4, door_close2. River-view-4 does not,
 // because no vocabulary holds the word in front.
 const abstract=/^(?:open|opens|close|closed|miss|misses|hit|hits|reserve|slot|slots|time|times|state|states|mode|modes|level|levels|rate|rates|view|views|size|sizes|width|height|depth|length|limit|limits|gap|gaps|step|steps|stage|phase|turn|turns|move|shift|shifts|swap|change|check|checks|test|tests|scan|scans|call|calls|wait|hold|stop|start|end|begin|run|runs|load|loads|store|save|read|write|order|rank|score|value|values|amount|share|split|merge|join|drop|drops|skip|pass|fail|fails|block|lock|locks|reset|retry|entry|exit|input|output|index|key|keys|type|types|class|kind|form|format|formats|group|groups|list|lists|set|sets|range|scope|scale|speed|pulse|delay|window|period|cycle|cycles|loop|trend|ratio|balance|margin|quota|target|goal|plan|draft|copy|note|notes|tag|tags|label|labels|title|text|line|lines|page|pages|count|counts|use|usage|map|maps|sort|part|parts|code|codes|report|record|records|event|events)$/;
 function built(v){
  if(file(v))return true;
  if(sited(v)||room(v)||madeUp(v))return false;
  {const w=v.toLowerCase().split(/[-_.]/).filter(p=>/^[a-z]{3,}$/.test(p.replace(/\d+$/,''))).map(p=>p.replace(/\d+$/,''));
   if(w.length>1&&abstract.test(w.at(-1))&&/^[a-z\d_.-]+$|^[A-Z\d_.-]+$/.test(v)&&w.every(x=>abstract.test(x)||Terms.strong(x)||Terms.weak(x)||thing.has(x)||acts.has(x)||technicalWord(x))&&!w.some(x=>NameThemes.has(x)))return true}
  // Objects of a database, identifiers with a kind in front, and names of ciphers.
  if(/^(?:tbl|vw|mv|idx|pk|fk|stg|dim|fct|fact|usp|sp|fn|seq|trg)_[a-z\d_]{3,}$/i.test(v)||/^[a-z]{2,5}_(?=[\da-f]*\d)[\da-f]{8,}$/.test(v)||/(?:sha[125]|nistp|25519|aes\d|gcm|cbc|hellman)/i.test(v)&&/-/.test(v))return true;
  // Skein-256, Kuznyechik-256, SSL_ERROR_BAD_MAC_READ, pg_temp_314, V7.31-SP4.
  if(/^[A-Z][A-Za-z]{2,}-(?:8|16|26|32|64|128|160|192|224|256|384|512)$/.test(v)||/^pg_[a-z_]+\d*$/.test(v)||/^[A-Z]*\d[A-Z\d]*[-_.]?(?:\d+\.)+\d+[\w.-]*$/.test(v)||/^[A-Z][A-Z\d]*(?:_[A-Z\d]+){2,}$/.test(v)&&!DeviceNames.kind(v)&&!/_\d{1,3}$/.test(v))return true;
  if(DeviceNames.kind(v)||environment.test(v)||/^(?:svc|sa|adm|admin|srv|beh|ext|usr)[-_.][a-z]/i.test(v)||/^[a-z]{1,4}-?(?=[\da-f]*\d)(?=[\da-f]*[a-f])[\da-f]{5,}$/i.test(v))return false;
  if(unit.test(v))return true;
  const words=pieces(v).filter(p=>/^\p{L}{2,}$/u.test(p)).map(p=>p.toLowerCase()).flatMap(w=>seam(w)||[w]),last=words.at(-1);
  // voorraadtelling-7: one long word of administration with a number.
  if(words.length===1&&/\d$/.test(v))return last.length>7&&strongWord(last)&&!host.has(last)&&!place.test(last);
  if(words.length<2||host.has(last)||user.has(last)||/\d$/.test(v)&&(place.test(last)||machine.test(last)&&!strongWord(last)))return false;
  if(!words.every(w=>strongWord(w)||weakWord(w)))return false;
  // patch-group, status-check: two words that software uses as well, the last one a kind of thing.
  const soft=w=>Terms.weak(w)||thing.has(w)||acts.has(w)||made.has(w)||label.has(w)||w.length<3;
  return words.some(strongWord)||words.every(soft)&&(made.has(last)||label.has(last)||last==='monitor');
 }
 // Does a compound hold a word that belongs to no vocabulary of computing or administration?
 // Then it can be a name, whatever its other words are: job-velvet-25, velvet-hook.
 const wordsOf=v=>pieces(v).filter(p=>/^\p{L}{3,}$/u.test(p)).map(p=>p.toLowerCase()).flatMap(w=>seam(w)||[w]);
 const foreign=v=>wordsOf(v).some(w=>!strongWord(w)&&!weakWord(w));
 // The form that administrators give to names, with at least one such word or a code: words
 // with a number behind or between them, a site code in front, or a hexadecimal part.
 const oddity=new Map();
 function odd(v){
  let r=oddity.get(v);
  if(r===undefined){r=strange(v);if(oddity.size<50000)oddity.set(v,r)}
  return r;
 }
 function strange(v){
  if(v.length<4||v.length>40||port.test(v)||/^v?\d/.test(v)||term(v)||Products.known(v)&&!/^[A-Z]{2,3}-(?=[\da-f]*[a-f])(?=[\da-f]*\d)[\da-f]{6}$/.test(v))return false;
  // QX-4c1d7e, q4c1d7e: a short code with hexadecimal digits.
  if(/^[A-Z]{2,3}-(?=[\da-f]*[a-f])(?=[\da-f]*\d)[\da-f]{6}$/.test(v)||/^[a-z](?=[\da-f]*\d)(?=[\da-f]*[a-f])[\da-f]{6}$/.test(v)&&!/^[\da-f]+$/.test(v))return true;
  // desk-314-15: a place or a machine with two numbers.
  if(/^[a-z]{3,}-\d{2,4}-\d{1,3}$/.test(v)&&!strongWord(v.split('-')[0]))return true;
  const words=wordsOf(v),last=words.at(-1);
  if(!words.length||!foreign(v)||made.has(last)||label.has(last)||lead.test(words[0])&&words.length>2)return false;
  if(/^[a-z]{3,}-\d{1,4}-[a-z]{3,}$|^[A-Z]{2,4}-[A-Z]{3,}-\d{2,4}$/.test(v))return true;
  return /^[a-z]{3,}(?:[-_][a-z]{3,}){0,2}[-_]?\d{2,6}$/.test(v)&&!/^(?:19|20)\d\d$/.test(v.replace(/^\D+/,''));
 }
 // The same for a place that asks for a name. Without a number the form says too little.
 const settled=v=>fixed(v)||!/\d/.test(v)&&object(v);
 // The form of an account: two parts with an underscore and a number, or a letter in front
 // of a word with a number: vos12_mira, m-vos12. A machine name holds no underscore.
 const accountLike=v=>(/^[a-z]+\d*_[a-z]+\d*$/.test(v)&&/\d/.test(v)||/^[a-z]-[a-z]{3,}\d{1,4}$/.test(v))&&v.length>5&&!fixed(v)&&!Products.known(v);
 // Could this text be a name, going by its form alone? Words with a number, a short code
 // with hexadecimal digits, or an account. Not when its words say what it is.
 const code=/^[a-z]{1,3}(?=[\da-f]*(?:\d[a-f]|[a-f]\d)|\d{4,8}-)[\da-f]{4,8}(?:-\d{1,3})?$/i,owned=/^[a-z]{4,}_[a-z]{1,2}$/,worded=/^[a-z]+(?:[-_][a-z]+){0,3}[-_]?\d{1,6}$|^[a-z]{3,}\d{1,6}[-_][a-z]{2,}$/i;
 const doubtful=v=>v.length>4&&!plainTag(v)&&v.length<41&&(accountLike(v)||owned.test(v)&&!Lexicon.known(v.replace(/_.*/,''))||worded.test(v)||code.test(v)&&/[a-z]/i.test(v))&&!/^[a-z]{1,2}\d+$/i.test(v)&&(!/^[A-Z\d-]+$/.test(v)||code.test(v)||v.split(/[-\d]+/).filter(Boolean).every(w=>w.length>2&&IC.isWord(w.toLowerCase())))&&!/^[a-z]+\d$|[a-z]v\d{1,2}$|^SN\d+$|^[A-Z]{2,4}-\d+$|^[A-Z]+(?:_[A-Z\d]+)+$|^[\da-fA-F]+$|^(?:us|eu|ap|sa|ca|me|af|il)-[a-z]+-\d$/.test(v)&&!fixed(v)&&!Products.known(v)&&!port.test(v);
 // One word of the vocabulary with a number, and a compound that ends with such a word.
 function plainTag(v){
  const w=v.toLowerCase().split(/[-_.]|(?<=\d)(?=[a-z])/).map(p=>p.replace(/\d+$/,'')).filter(p=>p.length>1);
  if(!w.length||sited(v)||madeUp(v)||NameThemes.has(w[0])||/^[a-z]+-\d{3,}$/.test(v))return false;
  return w.length===1&&(Terms.weak(w[0])||everyday.has(w[0])||Terms.strong(w[0]))||w.length>1&&!/\d$/.test(v)&&(strongWord(w.at(-1))||abstract.test(w.at(-1))||/^(?:nl|en|de|fr|be|eu|enabled|disabled|regime|temperature|temperatuur|stroom|druk|speed|snelheid|flow)$/.test(w.at(-1)))&&!NameThemes.has(w.at(-1));
 }
 // TapChanger2, KX-90, ERR-FEED-3, ptz_preset3, spoelgang-3: a type, an alarm, a preset or a
 // step has the form of a name. Without a word that people give to machines it is no reason to
 // point at it.
 const taglike=v=>{
  if(formed(v)||DeviceNames.formal(v))return false;
  const w=v.toLowerCase().split(/[-_.]|(?<=[a-z])(?=\d)|(?<=\d)(?=[a-z])/).filter(p=>/^[a-z]{2,}$/.test(p)),named=w.some(x=>NameThemes.has(x)||fixture.has(x)||area.has(x)||theme.has(x)||GivenNames.has(x)||Surnames.has(x));
  if(/[a-z]/.test(v)&&/[A-Z]/.test(v))return !named||/^[A-Z]/.test(v)&&!/^[A-Z][a-z]+\d+$/.test(v);
  if(/^[A-Z]{2,3}[-_]\d{1,3}$/.test(v))return !/^(?:CNC|TBL|MFP|PLC|HMI|CAM|PC|LT|NB|WS|TAB|SCN|SRV|SW|FW|AP|DC|FS|VM|NAS|UPS|KVM|PRT|PRN|NVR|TV|POS|MRI|CT|AGV)/.test(v);
  if(/^(?:ERR|ERROR|FOUT|LNK|ALM|ALARM|EVT|SIG|RC|RES|STAT|FLOW|TRAY|STEP|BAND|MODE|REG|DRV|KEY|IVR|NET|SEQ)[-_]/i.test(v))return true;
  if(/^[a-z\d]+(?:_[a-z\d]+)+$/.test(v))return !named&&!/\d{4,}$/.test(v)&&!/^[a-z]{2,4}_[a-z]{4,}$/.test(v);
  return !named&&/^[a-z]{5,}-?\d{1,3}$/.test(v)&&/(?:atie|ing|gang|run|ment|um|heid|tie|fase|ronde|slag|stap|proef|test|groep)$/.test(w[0]||'');
 };
 const machine=/^(?:db|database|web|mail|app|api|proxy|print|printer|file|backup|monitor|storage|log|cache|build|test|dev|prod|office|pos|lab|cam|key|gate|door|box|core|edge|dist|access|sales|finance|hr)$/;

 // Names that organizations like to give to machines and that are no everyday word in a log:
 // mythology, planets and stars, as RFC 1178 describes.
 const theme=set(`zeus hera apollo artemis athena ares hermes hades poseidon demeter dionysus hephaestus aphrodite hestia kronos cronos atlas prometheus helios selene eos nyx gaia uranus rhea themis hyperion iapetus
  jupiter juno minerva mars venus mercury mercurius vulcan pluto neptune neptunus saturn saturnus ceres bacchus diana janus vesta odin thor loki freya freyja tyr baldur balder heimdall frigg njord bragi fenrir
  osiris isis horus anubis thoth sekhmet bastet hathor ptah gandalf merlin arthur lancelot avalon camelot excalibur titan titania oberon triton nereid charon callisto europa ganymede phobos deimos miranda ariel umbriel
  sirius vega rigel altair deneb antares arcturus polaris betelgeuse aldebaran orion andromeda cassiopeia pegasus perseus hercules phoenix hydra medusa minotaur cerberus sphinx griffin gryphon goliath pandora icarus daedalus
  achilles hector ajax odysseus penelope calypso circe nemesis nike pythia sibyl valhalla asgard midgard olympus elysium babylon atlantis`);

 // Network interfaces, terminals and disks. Every machine has the same ones.
 const port=/^enp\d+s\d+(?:f\d+)?$|^(?:eth|ens|eno|enp|enx|em|psu|fan|slot|wlan|wlp|wwan|tun|tap|utun|ppp|veth|bond|team|br|br-|virbr|vmbr|docker|cni|flannel|wg|ae|reth|mgmt|irb|vlan|vsys|vmnic|vmk|vswitch|lo|v?tty|ttys|ttyusb|ttyacm|pts|vty|com|lpt|usb|dm-|md|loop|sr|nvme|zd|raid|datastore|igb|ixgbe|bge|bce|gp|io|cpu|ge-|xe-|et-|gi|te|fa|po|port-?|portchannel|port-channel|gigabitethernet|tengigabitethernet|fastethernet|ethernet|loopback|tunnel)[\da-f]*(?:[\d/.:np-]*)$/i;

 // Can this text be a name at all? Ordinary words need a place that asks for a name.
 const certain=w=>Lexicon.certain(w);
 const word=v=>/^[\p{L}'’]+$/u.test(v);
 // A letter and digit form, or a form with hyphens, that names no rule, job or release.
 function nameLike(v){
  if(v.length<3||v.length>63||!/[a-z]/i.test(v)||/^[\da-f]{8,}$/i.test(v)||/^0x/i.test(v)||/^v?\d+(?:[.\-_]\d+)*[a-z]?$/i.test(v))return false;
  if(/\.(?:exe|dll|sys|ps1|cmd|bat|sh|py|js|log|txt|xml|json|csv|conf|cfg|ini|zip|gz|pdf|docx?|xlsx?|html?|php|jar|service|socket|timer)$/i.test(v))return false;
  return /\d/.test(v)||/[-_]/.test(v)||!Lexicon.known(v)||theme.has(v.toLowerCase())||NameThemes.has(v.toLowerCase());
 }
 // Words directly in front of a value in running text.
 const machineCue='(?:[Hh]ost(?:name)?|[a-z]*(?:server|regelaar|apparaat|toestel|computer|controller|terminal|station|unit|printer|scanner|lezer|camera)|AP|[Ss]erver|[Nn]ode|[Mm]achine|[Ww]orkstation|[Ww]erkstation|[Ww]erkplek|[Ll]aptop|[Cc]omputer|[Tt]oestel|[Aa]pparaat|[Dd]evice|[Ee]ndpoint|PC|pc|VM|vm|[Pp]rinter|[Ss]witch|[Rr]outer|[Ff]irewall|[Gg]ateway|[Tt]erminal|[Hh]ypervisor|[Dd]omain controller|[Dd]omeincontroller|[Ss]ysteem|[Ss]tandby|[Rr]eplica|[Bb]roker|[Rr]egelaar|[Cc]ontroller|[Ss]ensor)';
 const accountCue='(?:(?:[Ww]achtwoord|[Pp]assword|[Mm]ailbox|[Pp]ostvak|(?:[Ll]og[io]n|[Ss]ign-?in|[Ss]ession|[Ss]essie|[Aa]anmelding)(?! \\w+ (?:the|de|het) )) (?:van|of|for|voor)|[Aa]ccount|[Gg]ebruiker(?:saccount|snaam)?|[Uu]ser(?: ?[Nn]ame)?|[Ll]ogin|[Aa]cct|[Oo]perator|[Oo]wner|[Ee]igenaar|[Aa]dmin(?:istrator)?|[Bb]eheerder|[Aa]anmeldnaam|[Ii]nlognaam|[Uu]sername|[Cc]reds?|[Cc]redentials(?: (?:for|of|van|voor))?|[Tt]echnician|[Mm]onteur|[Kk]assier|[Cc]ashier|[Cc]hauffeur|[Aa]potheker|[Vv]erpleegkundige|[Dd]ocent|[Bb]ehandelaar|[Uu]nlock|[Dd]eblokkeer|[Oo]ntgrendel|(?:Get|Set|Remove|New)-ADUser|(?:Unlock|Enable|Disable)-ADAccount|[Aa]nalist|[Aa]nalyst)';
 // "beheerd door", "started by", "signed in as".
 const actorCue='(?:(?:[a-z]{3,}(?:ed|wn|en)|run|made|sent|set|built|opened|beheerd|ge\\w{3,}|(?:in|uit|aan|af|op|toe|over|door|weer)ge\\w{2,}|(?:ver|be|ont|her)\\w{3,}(?:d|t|en))[ ](?:by|door)|(?:logged|signed)(?:[ -](?:in|on))? as|(?:logt|log|inloggen|aanmelden|meldt|sign) (?:je )?(?:in |aan )?(?:met|with)|connected as|(?:ingelogd|aangemeld|gestart|draait|uitgevoerd|verbonden|loopt) als|(?:authenticated|running|run|runs|started|executed) as|(?:[Uu]itvoering|[Ww]ijziging|[Aa]anvraag|[Aa]kkoord|[Gg]oedkeuring|[Mm]elding|[Vv]erzoek|[Aa]ctie|[Cc]hange|[Aa]pproval|[Rr]equest) (?:door|by)|(?:logged|signed)[- ]on|(?:sudo|su) (?:to|as|by)|on behalf of|(?:from|van) (?:the )?console by|for (?:invalid )?user|namens gebruiker)';
 // A sign-in or a state only fits a machine.
 const accessCue='(?:(?:[Ii]nlog\\w*|[Aa]anmeld\\w*|[Ii]ngelogd|[Aa]angemeld|[Vv]erbonden|[Vv]erbinding(?: gemaakt)?|(?:log|sign|logg|sign)(?:ed|ing)?[ -]?(?:in|on)|logged in|logon|login|[Cc]onnect(?:ed|ing|ion)?|reboot(?:ed)?|restart(?:ed)?|ssh|rdp|telnet|ping)[ ](?:on[ ]to|onto|into|to|on|op|met|with|naar|via|van|of)|(?:reach|bereiken|bereikt|gekoppeld aan|koppelen aan|connected to|deployed to|pushed to|failover to|Test-NetConnection|Test-Connection|Enter-PSSession|[Cc]heck|[Uu]pgrade|[Cc]ontroleer|netwerkkaart van|box called|machine called)|\\b(?:ssh|ping|telnet|traceroute|nslookup|rdp))';
 const state='(?:(?:is|was|staat|blijft|gaat|went|came|raakt|raakte|werd|wordt)(?: (?:weer|nu|now|again|back|still|nog|even))?[ ](?:offline|online|down|up|unreachable|reachable|onbereikbaar|bereikbaar|rebooted|restarted|rebooting|herstart|opnieuw gestart|uitgeschakeld|isolated|ge[\u00efi]soleerd|quarantined|unresponsive|patched|reimaged|gewist|besmet|infected|compromised|gecompromitteerd|encrypted|versleuteld|gestolen|stolen)|(?:reboots|rebooted|restarts|restarted|herstart|crashte|crashed|reageert|antwoordt|answers|responds|did not (?:answer|respond)|does not (?:answer|respond)))';
 // A word next to a name that says what it is: "policy video-qos-93", "nightly-sync-73 job".
 const label=set(`job jobs task tasks taak taken rule rules regel regels firewallregel firewallrule policy policies beleid profile profiles profiel profielen process processes proces processen service services dienst diensten daemon queue queues wachtrij wachtrijen
  template templates sjabloon package packages pakket pakketten release releases versie version versions build builds pipeline workflow channel kanaal topic module modules plugin script scripts signature group groups groep groepen role rol image driver library
  protocol cipher kernel firmware patch patches hotfix feature branch tag report rapport schema table tabel index key sleutel interface poort port vlan zone datastore volume disk schijf stage step phase fase wave ring batch set ruleset regelset list lijst filter
  route map pool codec error fout code event alert melding class type category categorie component onderdeel container connector update upgrade upgrading updating bijwerken installatie installation install installing installed protocol thread worker acl cluster certificate bundle artifact playbook baseline`);
 const heads=set(`job jobs task rule rules policy profile process service queue template package update patch release build pipeline workflow channel topic module plugin script signature group role image driver library kernel protocol cipher taak regel beleid profiel proces dienst wachtrij sjabloon pakket run connector container thread worker component playbook`);
 const near=new RegExp('(?<![\\p{L}\\d_-])([\\p{L}-]+)[\'"\u2018\u201c(]?[ ](?:(?:van|of|to|naar|the|de|het|is|now|nu)[ ])?[\'"\u2018\u201c(]?$','u');
 function labelled(before,after){
  if(!/[\p{L}]['"\u2018\u201c(]?[ ]['"\u2018\u201c(]?$/u.test(before.slice(-4))&&!/^['"\u2019\u201d)]?[ -]\p{L}/u.test(after))return false;
  const b=near.exec(before.slice(-48)),last=b&&b[1].toLowerCase().split('-').at(-1);
  if(last&&label.has(last))return true;
  const a=/^['"\u2019\u201d)]?[ -]([\p{L}]+)/u.exec(after);
  return !!a&&heads.has(a[1].toLowerCase());
 }
 return {taglike,fixture:w=>fixture.has(w)||area.has(w)||either.has(w),about,login,personal,measure,madeUp,sited,room,asset,formed,amount,environment:v=>environment.test(v),kindOfThing:key=>{const w=split(key).filter(x=>!shape.has(x)&&!number.has(x));return w.length>0&&label.has(w.at(-1))},labelled,machineCue,accountCue,actorCue,accessCue,state,port:v=>port.test(v)&&!/^(?:LPT|COM)-?\d{3,}$/.test(v)||/^(?:[shv]d|xvd)[a-z]\d{0,2}$/.test(v),field,object,fixed,settled,term,foreign,odd,file,strong:strongWord,weak:weakWord,seam,technical:technicalWord,everyday:w=>everyday.has(w),coded:v=>/^[a-z]{1,3}[\da-f]{4,8}-\d{1,3}$/i.test(v),accountLike,doubtful,nameLike,theme:v=>theme.has(v.toLowerCase())||NameThemes.has(v.toLowerCase()),split,user:w=>user.has(w),host:w=>host.has(w),identity:w=>user.has(w)?'USER':host.has(w)?'HOST':null,thing:w=>thing.has(w)||acts.has(w),pieces,word,certain};
})();
