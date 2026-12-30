// Places that ask for an account or a machine, whatever stands there. A line is read as a
// row of words, numbers and values that were masked before. A sentence tells by its verbs who
// acts and who receives something: "handed over to 704188", "704188 signed off". A record
// tells it by what its other cells hold. The detector masks the clear cases (sure), the
// final check points at the others as well.
const Slots=(()=>{
 const set=s=>new Set(s.trim().split(/\s+/)),fold=s=>s.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase();
 // Someone gets something. The receiver follows after "to", "aan" or "naar".
 const given=set(`assigned reassigned handed passed issued lent loaned given gave granted awarded dispatched escalated delegated forwarded transferred sent returned delivered referred entrusted reported rented offered allotted allocated
  toegewezen toegekend toebedeeld uitgegeven uitgereikt uitgeleend geleend verstrekt overgedragen overhandigd afgegeven gegeven teruggegeven doorgegeven doorgezet doorgestuurd doorverbonden gestuurd verstuurd verzonden gemeld gerapporteerd geescaleerd gedelegeerd verhuurd afgeleverd geleverd teruggebracht overgezet overgeschreven overgeboekt toevertrouwd aangeboden verleend uitbesteed voorgelegd teruggestuurd`);
 // What a person does. Behind these words stands what it was done with, or a particle.
 const acts=set(`signed logged clocked badged checked tapped punched took takes gave gives left leaves came comes went goes wrote writes said says asked asks wants called calls reported reports requested requests entered enters joined joins submitted submits approved approves rejected rejects relieved relieves confirmed confirms acknowledged acknowledges denied denies accepted accepts claimed claims opened opens closed closes returned returns handed hands picked picks collected collects borrowed borrows uploaded uploads downloaded downloads edited edits changed changes released releases started starts stopped stops ran runs created creates deleted deletes removed removes renamed renames scanned scans printed prints reviewed reviews finished finishes completed completes cancelled cancels ordered orders booked books paid pays sold sells moved moves reset resets unlocked unlocks swapped swaps replaced replaces noted notes answered answers forgot lost found brought brings returned tried tries needs has had does did kept keeps got gets blocked blocks updated updates impersonated impersonates connected connects raised raises used uses installed installs attached attaches unplugged unplugs mailed mails phoned phones shared shares saved saves switched switches tested tests noticed notices handled handles loaded loads shipped ships weighed weighs measured measures signals signalled flagged flags parked parks
  tekende tekent meldde meldt belde belt logde logt opende opent sloot sluit startte start stopte stopt bevestigde bevestigt keurde keurt vroeg vraagt nam neemt gaf geeft leverde levert wijzigde wijzigt verwijderde verwijdert maakte maakt voegde voegt registreerde registreert scande scant printte print accepteerde accepteert weigerde weigert annuleerde annuleert controleerde controleert paste past zette zet kwam komt ging gaat haalde haalt bracht brengt checkte checkt vertrok vertrekt stuurde stuurt heeft had leende leent boekte boekt verwerkte draagt droeg rondde rondt schreef schrijft reageerde reageert wil mag moet kon kan bestelde bestelt betaalde betaalt vond vindt verloor plaatste plaatst verplaatste legde legt exported exports imported imports copied copies granted grants revoked revokes restored restores merged merges pushed pushes pulled pulls corrected corrects mounted mounts enabled enables disabled disables deployed deploys rolled rolls exporteerde exporteert importeerde importeert kopieerde kopieert ruilde ruilt pakt pakte mist miste wacht wachtte wachten kwamen staat stond deed doet werkte nam vergat probeerde probeert kreeg krijgt dacht denkt gebruikte gebruikt zag ziet las leest hielp helpt bezocht bezoekt werkt wees wijst zocht zoekt koppelde koppelt installeerde installeert sloeg slaat bewaarde bewaart testte mailde mailt liet laat hoorde hoort kocht koopt ontving ontvangt hervatte hervat verving vervangt plant kijkt keek deelde deelt telde telt woog weegt merkte merkt drukte drukt trok trekt hing hangt droeg weet wist`);
 // Words that can also say what was done to a number of things: "704188 imported from x".
 // Words that open a clause, so that the one who acts comes next.
 const opener=set('zoals before dat that want because omdat terwijl while nadat after toen when als since zodra until totdat voordat so dus but maar where waar whenever wanneer if en and');
 const adverb=set('eerst zelf nog ook al just also never always only still then later first alleen toen daarna meteen net weer opnieuw soms immediately finally now nu');
 const article=set('mee het de een dit dat zijn haar nog weer opnieuw al niet ook alleen zelf geen the a an her his their');
 const whose=set('pas pasje toegangspas badge account login wachtwoord password sessie session profiel profile mailbox postvak rechten rights kaart card certificaat certificate verzoek request behalf aanvraag initiatief naam machtiging');
 const calling=set('ask asked vraag vroeg tell told mail mailde bel belde contact call called notify cc hi hello hallo beste dear hoi dank thanks thank ping message app');
 const passive=/(?:ed|en|wn|nt|ld|id|ught)$/,particle=set('in out on off up over af uit aan op toe mee terug door');
 // Someone undergoes something, and a preposition or an arrow follows.
 const undergo=set(`admit admitted accept accepted verified verify identified recognised recognized authenticated authorised authorized enrolled registered assigned relieved notified paged invited blocked unlocked locked suspended welcomed greeted refused onboarded offboarded badged phoned emailed contacted reminded warned escorted
  toegelaten aangemeld afgemeld herkend geverifieerd geregistreerd gewaarschuwd uitgenodigd geblokkeerd gedeblokkeerd ontgrendeld geschorst gebeld gemaild begeleid ingeschreven uitgeschreven`);
 const join=set('to for at against on from as in with about after by via of over aan voor bij tegen op van vanaf als met over na door via naar per om en and or of namens tijdens during until tot sinds since langs past along');
 // Places and machines that carry a name of their own.
 const spot=set(`cabine balie loket kassa kiosk terminal checkpoint gate poort slagboom lift locker kluis automaat zuil paal kraan pomp robot oven turbine boiler omvormer heftruck truck bus tram trein wagen voertuig vehicle vessel crane forklift booth desk counter register till panel paneel scherm screen display tablet handheld scanner reader lezer sensor camera printer server host node machine laptop computer werkstation workstation werkplek toestel apparaat device endpoint station unit controller regelaar router switch firewall gateway hypervisor tv beamer projector plotter copier intercom telefoon phone handset mixer encoder decoder speler player recorder radio antenne antenna meter weegschaal vriezer koelkast incubator centrifuge microscoop microscope analyzer pers press draaibank lathe maaier tractor drone boot schip ship ferry`);
 const quantity=/^(?:reduced|increased|raised|lowered|grew|rose|fell|dropped|divided|multiplied|incremented|decremented|exceeded|limited|capped|verhoogd|verlaagd|gestegen|gedaald|gedeeld|vermeerderd|verminderd|beperkt|begrensd|toegenomen|afgenomen|set|ingesteld|gezet|changed|gewijzigd)$/;
 // Behind a number: what is measured or counted. The second list also follows an account.
 const measured=/^(?:ms|msec|s|sec|secs|seconds?|seconden|minutes?|min|minuten|hours?|uur|days?|dagen|bytes?|kb|mb|gb|tb|kib|mib|gib|bits?|kbps|mbps|rows?|rijen|regels|lines?|records?|items?|files?|bestanden|entries|messages?|berichten|packets?|pakketten|events?|hits|times|keer|maal|x|km|m|cm|mm|kg|g|l|ltr|liter|kwh|kw|w|v|a|hz|khz|mhz|ghz|rpm|ppm|euro|eur|usd|pct|percent|procent|pages?|pagina|points?|punten|users?|gebruikers|people|personen|tokens?|steps?|stappen|units?|stuks|jobs?|tasks?|requests?|sessions?|connections?|calls?|orders?|tickets?|objects?|blocks?|frames?|samples?|cycles?|retries|attempts?|pogingen|words?|woorden|chars?|tekens|copies|kopieen|results?|resultaten|errors?|fouten|warnings?)$/;
 const unit={test:w=>measured.test(w)||/^(?:of|van|per|and|total|totaal|deleted|created|skipped|failed|processed|verwerkt|imported|exported|written|read|sent|received|remaining|free|used|open|left)$/.test(w)};
 // Does a word in front of a number say what is numbered? "ticket 704188".
 const filler=set(`daarna daarvoor hierna hiervoor toen nu ook nog weer al niet wel dan maar dus want omdat terwijl later eerder vervolgens nogmaals opnieuw alleen samen ondertussen intussen inmiddels eerst straks meteen direct altijd soms vaak nooit misschien waarschijnlijk is was waren werd werden wordt worden zijn heeft hebben had hadden kan kon moet mag wil zal zou de het een deze die dit dat als of en noch zowel tussen zonder binnen buiten tegen rond ongeveer ruim bijna minstens hooguit then now also again still already not only later earlier before after once always never maybe perhaps meanwhile afterwards finally however because while when where who that this these those is was were be been are has have had can could will would should may might must just even both either neither about around nearly almost over under`);
 const numbered=w=>!!w&&!filler.has(w)&&!given.has(w)&&!undergo.has(w)&&!acts.has(w)&&!join.has(w)&&!Lexicon.small(w)&&!Roles.user(w)&&!/(?:ed|ing)$|^ge\w+[dt]$/.test(w);
 const thing=w=>numbered(w)&&(Roles.thing(w)||Roles.technical(w)||Roles.host(w)||Terms.strong(w)||Terms.weak(w)||Lexicon.certain(w)||spot.has(w)||/(?:bon|nummer|nr|code|order|zaak|dossier|kaart|polis|factuur|zending|rit|partij|artikel|lading|zegel|serie|reeks|volg|stand|teller|kenmerk|referentie)$/.test(w));
 // On duty, on behalf of, at hand: words that stand without an article in these places anyway.
 const idiom=set(`behalf duty hold demand purpose track board premise premises vacation leave sight schedule average paper scratch home abroad above below there here where hand mistake accident phone email mail letter train foot heart nature name birth law virtue means way reason example instance request default night noon midnight dawn dusk risk ease length last least most best first once twice loan sale stock standby battery mains site shift stage
  challenge expired denied accepted granted pending approved success failure timeout call
  afstand locatie slot zijn haar deze mijn onze afroep aanvraag afwijkingen orde kantoor vakantie verzoek straat school werk papier voorraad tijd termijn proef basis grond voorhand hetzelfde zichzelf elkaar iemand niemand iedereen wie wat waar toen sindsdien daarna daarvoor hierbij hiermee tevoren vandaag morgen gisteren vannacht heden nieuw oud groen rood geel blauw oranje zwart wit scherp stand gang gebied rij zolder kelder hoek`);
 const number=v=>/^\d{5,9}$/.test(v)&&!Numbers.date(v);

 // The words, numbers, signs and masked values of one line.
 const words=/->|=>|<-|::|[\p{L}\d_](?:[\p{L}\d_$]|[.'\u2019@:\\/+&%-](?=[\p{L}\d_[]))*|[^\s]/gu;
 function read(text,from,to,spans,k){
  const out=[];let at=from;
  const plain=(a,b)=>{
   for(const m of text.slice(a,b).matchAll(words)){
    const v=m[0],start=a+m.index;
    if(!/[\p{L}\d]/u.test(v)){out.push({s:start,e:start+v.length,v,sign:true});continue}
    // Part of an address, a path or a pair: no value of its own.
    const before=text[start-1]||'',after=text[start+v.length]||'';
    out.push({s:start,e:start+v.length,v,w:fold(v),glued:/[\\/@=#$%&+~\w\]]/.test(before)||/[@=(\\\w[]/.test(after)||/[@\\/:%&+]/.test(v)||after===':'&&/\d/.test(text[start+v.length+1]||'')});
   }
  };
  for(;k<spans.length&&spans[k].start<to;k++){
   const s=spans[k];if(s.end<=from)continue;
   if(s.start>at)plain(at,s.start);
   out.push({s:s.start,e:s.end,type:s.type==='FIREWALL'?'HOST':s.type,w:''});at=Math.max(at,s.end);
  }
  if(at<to)plain(at,to);
  return out;
 }
 // What a word looks like. num: a long number. code: made up of letters and digits. person: built
 // from a family name or a given name. word: an ordinary or unknown word that no log uses.
 const kinds=new Map();
 function kind(v){
  let r=kinds.get(v);if(r===undefined){r=look(v);if(kinds.size<50000)kinds.set(v,r)}
  return r;
 }
 function look(v){
  if(/^\d+$/.test(v))return number(v)?'num':'';
  if(Roles.formed(v))return 'code';
  if(MadeUpPairs.has(v))return 'made';
  if(v.length<3||v.length>40||/^[\d.,:-]+$/.test(v)||Roles.port(v)||Roles.file(v))return '';
  if(Products.known(v)||Roles.term(v)||DomainNames.real(v))return '';
  // hoeksma88, evelien61: a family name or a given name with a number.
  {const m=/^([a-z]{3,})\d{1,4}$/.exec(v);if(m&&(Surnames.has(m[1])&&!Lexicon.certain(m[1])||Lexicon.name(m[1])))return 'person'}
  if(/^[A-Z\d]+(?:_[A-Z\d]+)+$/.test(v)&&!DeviceNames.kind(v)||/^[A-Z]{3,}\d{1,2}$/.test(v)&&(Lexicon.certain(v.replace(/\d+$/,''))||Roles.technical(v.replace(/\d+$/,'').toLowerCase())))return '';
  // hrm_larkspur, edge4c1d7e02: a short prefix in front of such a word or of a code.
  {const m=/^([a-z]{2,4})[-_]([a-z]{4,})$/.exec(v);if(m&&NameThemes.has(m[2])&&!Terms.strong(m[1])&&!Roles.technical(m[1])&&!Lexicon.small(m[1])&&!MadeUpPairs.adjective(m[1]))return 'code'}
  if(/^[a-z]{2,6}(?=[\da-f]*\d[\da-f]*\d)(?=[\da-f]*[a-f])[\da-f]{6,10}$/.test(v)&&!/^(?:sha|md|id|ip|mac|utf|iso|ec|rc|kv|px|hz|v|rev|ver)\d/.test(v)&&!/^[\da-f]+$/.test(v))return 'code';
  // k8-4c1d7e02, r.vermond: a kind of machine with a code, an initial with a family name.
  if(/^[a-z]{1,3}\d?-(?=[\da-f]*\d)(?=[\da-f]*[a-f])[\da-f]{6,8}$/.test(v)&&!/^(?:v|id|sha|md)\d?-/.test(v))return 'code';
  if(/^[a-z]\.[a-z]{4,}$/.test(v)&&!DomainNames.real(v)&&!Roles.file(v)&&!Terms.strong(v.slice(2))&&!Lexicon.certain(v.slice(2)))return 'person';
  {const m=/^([a-z]{3,})[-_]\d{1,4}$/.exec(v);if(m&&(GivenNames.has(m[1])||Lexicon.name(m[1])))return 'person'}
  if(/^[a-z]{1,3}[-_]\d{4}$/.test(v)&&!Roles.fixed(v)&&!/^(?:v|x|p|q|r|w|wk|kw|fy|cy|h|mt|po|so|nr|no|id)[-_](?:19|20)\d\d$/.test(v)&&!Terms.strong(v.replace(/[-_].*/,'')))return 'code';
  if(/\d/.test(v))return Roles.asset(v)||Roles.odd(v)||Roles.doubtful(v)&&!Roles.fixed(v)||DeviceNames.kind(v)&&!Roles.object(v)?'code':'';
  if(Surnames.personal(v)||Surnames.account(v))return 'person';
  if(/^[a-z]{3,}-[a-z]{3,}$/.test(v))return Roles.foreign(v)&&!Roles.fixed(v)?'pair':'';
  if(!/^(?:[a-z]{3,15}|[A-Z]{4,15})$/.test(v))return '';
  const w=v.toLowerCase();
  // milav, LARSV: a given name with the first letter of the family name, also in capitals.
  if(w.length>4&&!IC.isWord(w)&&!Lexicon.known(w)&&!Terms.strong(w)&&(x=>x.length>3&&(GivenNames.has(x)||Lexicon.name(x)))(w.slice(0,-1))||/^[A-Z]/.test(v)&&Surnames.account(w))return 'person';
  if(/^[a-z]/.test(v)&&GivenNames.has(w)&&!Roles.thing(w)&&!Lexicon.certain(w))return 'person';
  if(idiom.has(w)||Lexicon.certain(w)||Lexicon.small(w)||Roles.thing(w)||Roles.technical(w)||Roles.everyday(w)||Roles.field(w)||Terms.strong(w)||Terms.weak(w)||!IC.isWord(w)&&(Roles.seam(w)||Lexicon.compound(w))||acts.has(w)||given.has(w)||undergo.has(w)||spot.has(w)||join.has(w)||unit.test(w))return '';
  if(Lexicon.name(w)&&!IC.isWord(w)||/^[a-z]/.test(v)&&GivenNames.has(w))return 'person';
  if(/(?:ed|ing|ly|able|ible|ful|less|ion|ity|ment|ness|ous|ive|ize|ise|heid|lijk|baar|tie|schap|teit|elijke|ige|isch|ische)$/.test(w)||/^(?:ge|ver|be|ont|her|inge|uitge|aange|afge|opge|toege|overge|doorge|terugge)\w{3,}(?:[dt]|en)$/.test(w))return '';
  // opstarten, zoeken: a verb.
  if(!Roles.theme(w)&&/^[a-z]{3,}(?:[^aeiou]{2}|[aeiou]{2}[^aeiou])en$/.test(v)&&!Surnames.has(w))return '';
  return Roles.theme(w)?'theme':'word';
 }
 const people=new Set(['num','code','person']);
 // The account of a program: bot-planning, run_backup, svc_larkspur. A job can be called like
 // that as well, so the place has to ask for an account.
 const service=v=>/^(?:bot|svc|srv|run|fn|rpa|adm|admin|acct|beh|beheer|usr|sa|kst|plg|ploeg|shift|dsp|dienst|robot|tech|app|batch|api|sys|team|shop|loc|fac|ext|gast|guest|sync|cron|auto|ops|int|opr|oper|mdw|mdwr|medew|emp|empl|pers|tmp|temp|tijd|inh|inl|uzk|zzp|stg|stag|vst|wkn|flex|agt|agent|klt|cust|ptn|part|lev|sup|kas|bal|recep|vrw|desk|dsk|cx)[-_.][a-z][a-z\d]{2,}(?:[-_.][a-z\d]+)?$/.test(v)&&!Roles.file(v)&&!Products.known(v)&&!DomainNames.real(v);

 // find(text, spans): spans are the masked values in their order.
 function find(text,spans){
  const out=[],taken=new Set(),shapes=new Map();let k=0;
  for(const m of text.matchAll(/[^\r\n\u2028]+/g)){const n=shape(m[0]);if(n)shapes.set(n,(shapes.get(n)||0)+1)}
  // Where the text is about people and their access. Lines within 2,000 characters belong to it.
  const talk=[...text.matchAll(access)].map(m=>m.index);let near=0;
  const put=(t,type,sure,why)=>{if(t.type||t.sign||taken.has(t.s))return;taken.add(t.s);t.taken=type;out.push({start:t.s,end:t.e,type,sure,why})};
  for(const m of text.matchAll(/[^\r\n\u2028]+/g)){
   const from=m.index,to=from+m[0].length;
   while(k<spans.length&&spans[k].end<=from)k++;
   if(m[0].length>4000)continue;
   const list=read(text,from,to,spans,k);if(list.length<2)continue;
   while(near<talk.length&&talk[near]<from-2000)near++;
   sentence(text,list,put,talk[near]<to+2000);
   if(list.filter(t=>t.w&&Lexicon.small(t.w)||filler.has(t.w)||join.has(t.w)).length>1)unnamed(list,put);
   // a/b/c/d with blanks in some of the parts is a record, and no path.
   if((m[0].match(/\//g)||[]).length>2&&/ /.test(m[0])&&!/[\\]|:\/\/|(?:^|\s)[.~]?\/\w/.test(m[0]))slashed(text,from,m[0],spans,k,put);
   record(text,m[0],list,put,shapes.get(shape(m[0]))>1);
  }
  return out.sort((a,b)=>a.start-b.start);
 }
 function slashed(text,from,line,spans,k,put){
  const cells=[];let at=0;
  for(const c of line.split('/')){const v=c.trim(),s=from+at+c.indexOf(v);at+=c.length+1;if(v)cells.push({s,e:s+v.length,v,w:fold(v),type:spans.slice(k,k+400).find(x=>x.start<=s&&x.end>=s+v.length)?.type})}
  if(cells.length<4)return;
  const has=t=>cells.some(c=>c.type===t),people=event.test(line);
  for(const [i,c] of cells.entries()){
   if(c.type||!/^[\w.-]+$/.test(c.v))continue;
   const what=kind(c.v)||(service(c.v)?'person':'');
   if(what==='num'){if(!has('USER')&&people)put(c,'USER',false,'slash');continue}
   if(what==='code'||what==='person'||what==='made'||what==='theme')put(c,what==='person'?'USER':'HOST',what==='person'||Roles.formed(c.v)||Roles.asset(c.v),'slash');
   else if(what==='word'&&!has('USER')&&people)put(c,'USER',false,'slash');
  }
 }
 // Signs that may stand between a cue and its value, and signs that open a clause.
 const opens=/^["'\u2018\u201c(<[:#]$/,clause=/^["'.:;!?,|\])>\u2013\u2014-]$|^(?:::|->|=>)$/;
 function sentence(text,list,put,access){
  const labelled=list.some(t=>t.type),nobody=!list.some(t=>t.type==='USER'),about=nobody&&access;
  for(let i=0;i<list.length;i++){
   const t=list[i];if(t.sign||t.type||t.glued)continue;
   const trio=!kind(t.v)&&/^[A-Z]{3}$/.test(t.v)&&about&&!Lexicon.known(t.v)&&!Products.known(t.v)&&!Terms.strong(t.w)&&!Terms.weak(t.w)&&!Roles.weak(t.w)&&!Roles.thing(t.w);
   if(trio){const p=list[i-1],q=list[i+1];if(p&&!p.sign&&/^(?:by|door|login|account|gebruiker|user)$/.test(p.w||'')&&(!q||q.sign||join.has(q.w)))put(t,'USER',false,'trio');continue}
   const form=kind(t.v),what=(!form||form==='pair')&&service(t.v)?'service':form;if(!what){if(labelled||about||thingLike(t.v)>2)thingIn(list,i,put);continue}
   const n1=list[i+1],n2=list[i+2];let b=i-1,colon=false;while(b>=0&&list[b].sign&&opens.test(list[b].v)&&b>i-3){colon||=list[b].v===':';b--}
   const p1=list[b],p2=list[b-1],cue=p1&&!p1.sign?p1.w||'':'',next=n1&&!n1.sign?n1.w||'':'',ended=!n1||n1.sign&&!/^[-/%*+=]$/.test(n1.v);
   // "[09:14] 704188: the scanner is slow": who says something.
   if(i>0&&i<6&&n1?.v===':'&&text[n1.e]===' '&&(people.has(what)||what==='word'&&!IC.isWord(t.w))&&list.slice(0,i).every(x=>x.sign||/^\d{1,2}:\d\d(?::\d\d)?$|^\d{4}-\d\d-\d\d/.test(x.v||''))&&list.slice(0,i).some(x=>/\d:\d\d/.test(x.v||''))){put(t,'USER',true,'chat');continue}
   // "Wachtwoord opnieuw ingesteld voor 704188".
   if(/^(?:for|voor|van|of)$/.test(cue)&&(what==='num'||what==='code'||what==='person')&&(ended||join.has(next))&&list.slice(Math.max(0,b-8),b).some(x=>/^(?:wachtwoord|password|passwd|toegangspas|mailbox|postvak|aanmelding|login|logon|sessie|session|badge|pincode|account)$/.test(x.w||''))){put(t,'USER',true,'access');continue}
   const reached=/^(?:to|aan|naar|by|door)$/.test(cue);
   if(what==='num'&&((reached?measured:unit).test(next)&&!acts.has(next)||n1?.sign&&/^[%/*]$/.test(n1.v)))continue;
   const known=people.has(what);
   if(what==='service'){
    if(/^(?:username|user|login|account|gebruiker|gebruikersnaam|inlognaam)$/.test(cue)&&!colon)put(t,'USER',/^(?:username|gebruikersnaam|inlognaam)$/.test(cue)||/^(?:bot|svc|rpa|adm|acct|beh|usr|sa|ext|opr|mdw|emp|zzp)/.test(t.v),'service');
    else if(/^(?:by|door|namens|as|als)$/.test(cue)||/^(?:to|aan|naar)$/.test(cue)&&list.slice(Math.max(0,b-4),b).some(x=>given.has(x.w)))put(t,'USER',/^(?:bot|svc|rpa|adm|acct|beh|usr|sa|ext)/.test(t.v),'service');
    else if(/^(?:accepted|rejected|add|added|remove|removed|unlock|reset|toevoegen|toegevoegd)$/.test(cue)||undergo.has(cue))put(t,'USER',false,'service');
    else if(/^(?:and|en|but|than|behalve|dan)$/.test(cue)&&(p2?.type==='USER'||/^(?:nobody|niemand|none|anyone|iedereen)$/.test(p2?.w||''))||/^(?:van|from|of)$/.test(cue)&&/^\d{3,}$/.test(p2?.v||'')||whose.has(p2?.w||'')&&/^(?:van|of)$/.test(cue)||calling.has(cue)||(opener.has(cue)||b<0||p1.sign)&&acts.has(next)&&!passive.test(next)||acts.has(cue)&&article.has(next)&&!p2?.type)put(t,'USER',false,'service');
    continue;
   }
   // 1. handed over to X, toegewezen aan X.
   if(/^(?:to|aan|naar)$/.test(cue)){
    let g=-1;for(let j=b-1;j>=0&&j>=b-5&&g<0;j--){if(list[j].sign&&!/^["')\]]$/.test(list[j].v))break;if(given.has(list[j].w))g=j}
    if(g>=0&&(known||what!=='pair')){put(t,'USER',known||what==='word'&&!IC.isWord(t.w),'given');continue}
   }
   // A list goes on: "assigned to 704188 en 704199".
   if(/^(?:en|and|of|or|&)$/.test(cue)&&known&&p2&&(p2.type==='USER'||p2.taken==='USER')){put(t,'USER',true,'list');continue}
   // 2. by X, door X.
   if(/^(?:by|door)$/.test(cue)&&!(p2&&quantity.test(p2.w||'')&&!/^(?:set|ingesteld|gezet|changed|gewijzigd)$/.test(p2.w||''))){
    if(known||what==='theme'||!IC.isWord(t.w)&&(ended||join.has(next)||/^(?:ge|ver|be|ont|aange|afge|uitge|opge|inge|over|door)\w+(?:[dt]|en)$/.test(next))){put(t,'USER',known||!IC.isWord(t.w)&&what!=='theme','by');continue}
    if(what==='word'&&labelled&&(join.has(next)||/^ge\w+[dt]$|^(?:ver|be|ont)\w+[dt]$/.test(next))){put(t,'USER',false,'by');continue}
   }
   // Ran on [HOST] as X, still X was logged in, runs under X.
   if((known||what==='word'&&!IC.isWord(t.w))&&(/^(?:as|als)$/.test(cue)&&p2?.type==='HOST'||/^(?:was|is|were|stond|staat)$/.test(next)&&/^(?:still|nog|currently|again|weer|logged|signed|ingelogd|aangemeld)$/.test(n2?.w||'')&&list.slice(i+2,i+6).some(x=>/^(?:logged|signed|ingelogd|aangemeld)$/.test(x.w||'')))){put(t,'USER',true,'session');continue}
   if(/^(?:under|onder)$/.test(cue)&&(known||what==='pair')){put(t,'USER',false,'under');continue}
   // Add X to a group.
   if(/^(?:add|remove|toevoegen)$/.test(cue)&&/^(?:to|from|aan)$/.test(next)&&(known||what==='word')){put(t,'USER',known,'group');continue}
   // Session opened for X from [IP].
   if(/^(?:for|voor)$/.test(cue)&&/^(?:from|vanaf|on|op)$/.test(next)&&/^(?:IP|HOST)$/.test(n2?.type||'')&&/^(?:session|sessie|opened|closed|login|logon|geopend|gesloten|password|wachtwoord)$/.test(list.slice(Math.max(0,b-3),b).map(x=>x.w||'').find(w=>/^(?:session|sessie|opened|closed|login|logon|geopend|gesloten|password|wachtwoord)$/.test(w))||'')&&what!=='pair'){put(t,'USER',known||!IC.isWord(t.w),'session');continue}
   if(what==='word'&&t.v.length<6&&!IC.isWord(t.w)&&Roles.user(cue)&&!colon&&acts.has(next)){put(t,'USER',false,'role');continue}
   if((b<0||p1.sign&&/^[.!?;]$/.test(p1.v))&&/^(?:please|graag|kun|can|could|wil|would|will)$/.test(next)&&(known||what==='word'&&!IC.isWord(t.w))){put(t,'USER',known&&what!=='num','asked');continue}
   // Mila Vermond 704188 handed in: the number behind a name.
   if(what==='num'&&nobody&&p1?.type==='PERSON'&&b===i-1&&acts.has(next)){put(t,'USER',true,'behind-name');continue}
   // Connected to k8-4c1d7e02.
   if(what==='code'&&/^(?:to|with|met|aan)$/.test(cue)&&/^(?:connected|reconnected|verbonden|gekoppeld|attached|linked)$/.test(p2?.w||'')){put(t,'HOST',true,'connected');continue}
   // Medewerker kvb: a short word behind a word for someone.
   if(/^(?:medewerker|gebruiker|employee|operator|user|collega|account)$/.test(cue)&&!colon&&what==='word'&&!IC.isWord(t.w)&&labelled){put(t,'USER',false,'role');continue}
   // Mila Vermond (X): the account of that person.
   if(list[i-1]?.v==='('&&list[i-2]?.type==='PERSON'&&n1?.v===')'&&(known||what==='word'||what==='theme')){put(t,'USER',true,'owner');continue}
   // Logged for X, registered to X.
   if(/^(?:for|voor|to|aan|op)$/.test(cue)&&/^(?:logged|registered|geregistreerd|gelogd|reserved|gereserveerd|booked|geboekt|held|bewaard)$/.test(p2?.w||'')&&(known||what==='word'&&!IC.isWord(t.w))){put(t,'USER',known,'given');continue}
   // 3. signed in as X, inloggen als X.
   if(/^(?:as|als)$/.test(cue)&&p2&&/^(?:in|on|aan|inloggen|aanmelden|ingelogd|aangemeld|login|logon|run|running|runs|gestart|draait|loopt|started|connected|verbonden|authenticated|known|bekend|geregistreerd|registered|systeem|system)$/.test(p2.w||'')){put(t,'USER',true,'as');continue}
   // The pass of X was refused, op verzoek van X.
   if(/^(?:van|of|from)$/.test(cue)&&whose.has(p2?.w||'')&&(ended||join.has(next)||filler.has(next)||undergo.has(next)||acts.has(next))&&(known||what==='word'&&t.v.length<6)){put(t,'USER',known,'whose');continue}
   // Ask X whether, hallo X.
   if(calling.has(cue)&&(known||what==='word'&&!IC.isWord(t.w)&&t.v.length<6)){put(t,'USER',known&&labelled,'called');continue}
   // "zoals 704188 eerst dacht", "before 704188 blocked it": the one who acts in a clause.
   if((opener.has(cue)||p1?.sign&&/^[;,.]$/.test(p1.v))&&(known||what==='word'&&!IC.isWord(t.w)&&t.v.length<7)&&(acts.has(next)&&!(passive.test(next)&&(!n2||n2.sign||join.has(n2.w||'')&&!particle.has(n2.w||'')))||adverb.has(next)&&acts.has(n2?.w||''))){put(t,'USER',known&&what!=='num','clause');continue}
   // "tekent 704188 mee", "heeft kvermond het bord": the verb comes first in Dutch.
   if(acts.has(cue)&&article.has(next)&&!(p2&&(p2.type||/^(?:hij|zij|ze|ik|we|wij|je|jij|jullie|wie|die|er|he|she|they|who|it|you|i)$/.test(p2.w||'')))&&(known||what==='word'&&!IC.isWord(t.w)&&t.v.length<7)){put(t,'USER',known&&what!=='num','inverted');continue}
   // "704188 was refused by": someone undergoes something.
   if((b<0||p1.sign||opener.has(cue)||/^(?:HOST|IP|MAC|ORG)$/.test(p1.type||'')||/^\d{4}-\d\d|\d:\d\d/.test(p1.v||''))&&/^(?:is|was|werd|wordt|has|heeft|kan|kon|could|cannot)$/.test(next)&&known&&(undergo.has(n2?.w||'')||/^(?:denied|granted|removed|added|disabled|enabled|expired|geweigerd|verwijderd|toegevoegd|uitgesloten|vergrendeld|niet)$/.test(n2?.w||''))){put(t,'USER',what!=='num'||labelled,'undergoes');continue}
   // 4. X signed off, X tekende af: at the start of a clause.
   const first=b<0||p1.sign||/^(?:INFO|WARN|WARNING|ERROR|NOTICE|DEBUG|AUDIT|TRACE|FATAL)$/.test(p1.v||'')||!p1.type&&!p1.sign&&kind(p1.v||'')==='code'&&/^(?:aangemeld|afgemeld|ingelogd|uitgelogd)$/.test(next)||/^(?:HOST|IP|MAC|ORG)$/.test(p1.type||'')||/^\d{1,2}[.:]\d\d$|^\d{4}-\d\d/.test(p1.v||'')||colon;
   if(first&&(acts.has(next)||/^(?:aangemeld|afgemeld|ingelogd|uitgelogd|ingeklokt|uitgeklokt|ingecheckt|uitgecheckt)$/.test(next))){
    const verb=next,then=/^(?:aan|af|in|uit)ge/.test(verb)?'in':n2&&!n2.sign?n2.w||(n2.type?'x':''):'';
    // "704188 created, 12 failed" counts. With an object or a particle someone does it.
    if(then&&!(passive.test(verb)&&join.has(then)&&!particle.has(then))&&(known||what==='theme'||!(p1?.v===',')&&(!IC.isWord(t.w)||labelled))){put(t,'USER',known||what!=='theme'&&!IC.isWord(t.w),'subject');continue}
   }
   // "704188 IN larkspur", "kvermond LOGOUT": what a door or a session writes behind a person.
   if(first&&n1&&!n1.sign&&!n1.type&&/^(?:IN|OUT|UIT|ENTER|EXIT|LOGIN|LOGOUT|LOGON|LOGOFF|JOIN|LEAVE)$/.test(n1.v)&&(known||labelled)){put(t,'USER',known,'event');continue}
   // "IN 704188 [HOST]", "[HOST] 704188 aangemeld".
   if(!/^(?:num|service)$/.test(what)&&nobody&&p1&&!p1.sign&&/^(?:LOGIN|LOGON|LOGOUT|LOGOFF|SIGNON|SIGNOFF|CHECKIN|CHECKOUT)$/.test(p1.v||'')){put(t,'USER',known,'event');continue}
   if(what==='num'&&nobody&&p1&&!p1.sign&&(/^(?:IN|OUT|UIT|DENY|DENIED|ALLOW|GRANTED|OPEN|LOGIN|LOGON|LOGOUT|LOGOFF)$/.test(p1.v||'')&&n1&&!n1.sign||/^(?:aangemeld|afgemeld|ingelogd|uitgelogd|ingeklokt|uitgeklokt)$/.test(next))){put(t,'USER',/ge(?:meld|logd|klokt)$/.test(next),'event');continue}
   // "tunneld[88]: kvermond disconnected after 50 s".
   if(first&&/^(?:dis)?connected$|^(?:dis|re)?connects$/.test(next)&&(known||what==='word')){put(t,'USER',known,'subject');continue}
   // 5. verified X against y, admit X -> y.
   if(undergo.has(cue)&&!(what==='word'&&IC.isWord(t.w)&&!(labelled&&n2?.type))&&(join.has(next)&&next!=='of'||n1?.sign&&/^(?:->|=>)$/.test(n1.v))){put(t,'USER',known&&(what!=='num'||labelled)||what==='word'&&!IC.isWord(t.w)&&labelled,'undergoes');continue}
   // 6. cabine X werd, kiosk X with: the word in front says what carries the name.
   if(spot.has(cue)&&what!=='num'&&what!=='person'&&!colon&&!(/^[A-Z]+$/.test(t.v)&&/^[A-Z]+$/.test(p1.v))&&!(what==='word'&&/s$/.test(t.w)&&IC.isWord(t.w.slice(0,-1)))){put(t,'HOST',what!=='word','spot');continue}
   // A word for someone in front: uitvoerder X, steward X.
   if(Roles.user(cue)&&!/^(?:account|badge|pas|user|login|uid|id|contact|ack|admin|owner|staff|personnel|personeel)$/.test(cue)&&known){put(t,'USER',true,'role');continue}
   // 7. on X for, via X, belde over X.
   // A room or a code with a preposition in front, also at the start of a sentence with a verb.
   if(Roles.formed(t.v)&&/^(?:in|to|naar|into|aan|met|with|van|of|tot|uit|out|tussen|between|en|and)$/.test(cue)){put(t,'HOST',true,'formed');continue}
   // Reset gedaan voor kvrm.
   if(what==='word'&&about&&/^(?:for|voor|from|van)$/.test(cue)&&!IC.isWord(t.w)&&t.v.length<14&&(ended||join.has(next))&&/^[a-z]+$/.test(t.v)&&!/(?:en|ing|heid|tie)$/.test(t.v)){put(t,'USER',false,'for');continue}
   // 8. A long number that no word explains, in a line without an account.
   if(what==='num'&&about&&/^(?:about|over|nummer|number|was|is|werkt|works|dat|that|en|and|met|with|login|account|for|voor)$/.test(cue)&&!quantity.test(p2?.w||'')&&!/^(?:totaal|total|teller|counter|waarde|value|stand|count|aantal)$/.test(p2?.w||'')&&(ended||filler.has(next)||acts.has(next)||join.has(next))){put(t,'USER',false,'context');continue}
   if(what==='num'&&labelled&&!list.some(x=>x.type==='USER')&&!thing(cue)&&!quantity.test(p2?.w||'')&&/^(?:voor|for|van|from|met|with|bij|via|namens|tegen|against)$/.test(cue)&&(ended||!numbered(next)||join.has(next))){put(t,'USER',false,'number');continue}
   if(/^(?:on|at|op|via|from|vanaf|onto|over|bij|behind|achter|naast|near|unplugged|rebooted|restarted|herstart|both)$/.test(cue)&&what!=='num'&&(ended||join.has(next)||/^(?:using|during|again|weer|opnieuw)$/.test(next)||/^(?:werd|is|was|has|heeft|staat|ging|by|handled)$/.test(next))&&!(p2&&/^(?:based|depends|gebaseerd|report|rapport)$/.test(p2.w||''))){put(t,what==='person'?'USER':'HOST',what==='code'&&Roles.formed(t.v)||what==='pair'&&t.v.split('-').some(w=>Roles.theme(w))||what==='theme'||what==='made','place');continue}
   // Any other word for a relation: copy of X, owns X, sticker X.
   if((what==='made'||what==='theme'&&labelled)&&(/^(?:of|van|owns|sticker|storing|left|reach|reached|bereikt|contacting|to|naar|with|met|for|voor|from|between|tussen|and|en|the|de|het)$/.test(cue)||first)){put(t,'HOST',false,'relation');continue}
  }
 }
 // A name of two ordinary words for things, zolder-klok or belt_scale_4, says too little by
 // its form. A machine in front of it, or a preposition with nothing technical around it, helps.
 function thingIn(list,i,put){
  const t=list[i],p1=list[i-1],n1=list[i+1];if(!/[-_\d]/.test(t.v)||thingLike(t.v)<2||Roles.taglike(t.v))return;
  const cue=p1&&!p1.sign?p1.w||'':'',next=n1&&!n1.sign?n1.w||'':'',ended=!n1||n1.sign&&!/^[-/%*+=]$/.test(n1.v);
  if(spot.has(cue)||Roles.host(cue)){put(t,'HOST',thingLike(t.v)>=3,'spot-thing');return}
  if(acts.has(cue)&&/^(?:USER|PERSON)$/.test(list[i-2]?.type||'')||/^(?:on|at|op|vanaf|naast|next|near|onto|behind|achter|unplugged|rebooted|restarted|herstart|both|image|copy|zodra|werkplek)$/.test(cue)&&(ended||join.has(next)||filler.has(next)||acts.has(next)||/^(?:using|during|again)$/.test(next)))put(t,'HOST',false,'place-thing');
 }
 // Is a text about people and their access? Then an unexplained number may be someone.
 const access=/\b(?:account\w*|gebruiker\w*|user\w*|login\w*|logon|inlog\w*|aangemeld|afgemeld|ingelogd|locked|unlock\w*|geblokkeerd|wachtwoord\w*|password\w*|pas|pasje|badge\w*|personeel\w*|medewerker\w*|employee\w*|reset|toegang|signed|sign-in|logged)\b/gi;
 // Someone signs in or shows a pass.
 const event=/\b(?:aangemeld|afgemeld|ingelogd|uitgelogd|inlog\w*|login|logon|logoff|logout|sign(?:ed|s)?[ -](?:in|out|on|off)|logged (?:in|on|out|off)|badge\w*|pas|kassier|cashier|bezoeker|visitor|medewerker|employee|toegang|access (?:granted|denied)|checked (?:in|out)|clocked|ingeklokt|uitgeklokt)\b/i;
 // A sentence that names a person, a firm or an address, but no machine and no account: the first
 // form in it that somebody made up.
 function unnamed(list,put){
  if(list.some(t=>/^(?:HOST|USER)$/.test(t.type||''))||!list.some(t=>t.type))return;
  for(let i=0;i<list.length;i++){const t=list[i];if(t.type||t.sign||t.glued)continue;const what=kind(t.v);if(!/^(?:code|made|person)$/.test(what)||Roles.taglike(t.v))continue;const cue=list[i-1]&&!list[i-1].sign?list[i-1].w||'':'';if(thing(cue)&&!spot.has(cue)&&!Roles.host(cue)&&!Roles.user(cue))continue;put(t,what==='person'?'USER':'HOST',false,'unnamed');return}
 }
 // A record: cells between separators, or words in a row without the small words of a sentence.
 const id=set('HOST USER IP IPV6 MAC PERSON ORG EMAIL DOMAIN');
 // Rows of one table look alike. What a column holds then follows from its other rows.
 const shape=line=>{const sep=['|','\t',';','::','~','^',','].find(x=>line.split(x).length>2);return sep?sep+line.split(sep).length:''};
 function record(text,line,list,put,row){
  const types=new Set(list.filter(t=>id.has(t.type)).map(t=>t.type)),forms=list.filter(t=>!t.type&&!t.sign&&!t.glued&&(Roles.formed(t.v)||Roles.asset(t.v)||kind(t.v)==='person'||service(t.v))).length;if(types.size+forms<(types.size||event.test(line)||/\d\d:\d\d|\d{4}-\d\d-\d\d/.test(line)?1:2))return;
  if(/"\s*:|<\/?[A-Za-z]/.test(line)||(line.match(/[\w\]"]=[\w["']/g)||[]).length>1)return;
  const seps=list.filter(t=>t.sign&&/^(?:[|;\t~^*]|::)$/.test(t.v)).length,slashes=(line.match(/ \/ /g)||[]).length,commas=(line.match(/,/g)||[]).length,tabs=(line.match(/\t| {2,}/g)||[]).length;
  const cut=(line.match(/\]\s?(?=\[)/g)||[]).length>1?/^\]$/:seps>1?/^(?:[|;~^*]|::)$/:slashes>1?/^\/$/:commas>2?/^,$/:null,small=list.filter(t=>t.w&&Lexicon.small(t.w)).length;
  // Without separators every word is a cell, unless it is a sentence.
  if(!cut&&!tabs&&(small>1||list.length<4))return;
  // "[reissue] x / y": the tag in front is no part of the first cell.
  if(list[0]?.v==='['&&!(cut&&cut.test(']'))){const e=list.findIndex(t=>t.v===']');if(e>0&&e<4&&!list.slice(1,e).some(t=>t.type))list=list.slice(e+1)}
  const cells=[];let cell=[],from=0;
  const flush=()=>{if(cell.length)cells.push(cell);cell=[]};
  for(const t of list){
   if(cut?t.sign&&cut.test(t.v):tabs>1&&!cut?cell.length&&/\t| {2,}/.test(text.slice(cell.at(-1).e,t.s)):true){flush();if(cut)continue}
   if(t.sign&&/^["'()[\]<>]$/.test(t.v))continue;
   cell.push(t);
  }
  flush();
  const alone=cells.filter(c=>c.length===1&&!c[0].type&&!c[0].sign&&!c[0].glued).map(c=>c[0]),long=alone.filter(t=>kind(t.v)==='num');
  // The last word of a short cell, when its form leaves no doubt: "rack 9 larkspur_sw5".
  for(const c of cells)if(cut&&c.length>1&&c.length<4){const t=c.at(-1);if(!t.type&&!t.sign&&!t.glued&&Roles.formed(t.v)&&types.size>1)put(t,'HOST',true,'cell-form')}
  // "tech kvermond", "chauffeur 704188 afgemeld": a word for someone and that person.
  for(const c of cells)if(c.length>1&&c.length<4&&!c[0].type&&Roles.user(c[0].w||'')&&!/^(?:account|admin|uid|id|pas|ack|staff|personeel)$/.test(c[0].w)){const t=c[1];if(!t.type&&!t.sign&&!t.glued&&(kind(t.v)||service(t.v)))put(t,'USER',people.has(kind(t.v)),'cell-role')}
  // "reader 704188" next to a machine that is known: who used it.
  if(types.has('HOST')&&!types.has('USER'))for(const c of cells)if(c.length===2&&Roles.host(c[0].w||'')&&!c[1].type&&kind(c[1].v||'')==='num')put(c[1],'USER',false,'cell-role');
  const user=types.has('USER'),host=types.has('HOST'),table=!!cut||tabs>1;
  for(const t of alone){
   if(table&&!user&&service(t.v)&&!Roles.sited(t.v)){put(t,'USER',false,'cell-service');continue}
   const what=kind(t.v);if(!what)continue;
   if(what==='num'){
    // Next to the machine or the person it belongs to, and not at the end, where counters stand.
    const c=cells.findIndex(x=>x[0]===t),near=x=>!!x&&(x.some(y=>/^(?:HOST|PERSON|IP|MAC|ORG)$/.test(y.type||''))||x.length===1&&!x[0].type&&/^(?:code|theme|pair|word)$/.test(kind(x[0].v)));
    const by=x=>x?.length===1&&x[0].type||'';
    if(table&&!user&&c>0&&c<cells.length-1&&(by(cells[c+1])==='PERSON'&&(by(cells[c-1])==='HOST'||cells[c-1].length===1&&Roles.formed(cells[c-1][0].v||'')||cells[c-1].length===1&&/^(?:code|theme)$/.test(kind(cells[c-1][0].v||'')))&&/^\W*\d{1,4}[-/.]\d\d?[-/.]\d{1,4}/.test(line)||c<4&&by(cells[c+1])==='IP'&&/^(?:HOST|MAC|PERSON)$/.test(by(cells[c+2])||by(cells[c-1]))||c===1&&by(cells[2])==='IP'&&/^[A-Za-z_.]+\d?$/.test(cells[0][0].v||''))){put(t,'USER',false,'cell-number');continue}
    if(table&&(!row||event.test(line))&&!user&&(long.length===1||long.length<4&&event.test(line))&&c<cells.length-1&&(near(cells[c-1])||c>1&&event.test(cells[c-1].map(y=>y.v||'').join(' '))&&near(cells[c-2])||(!c||/\d:\d\d|^\d{4}-\d\d/.test(cells[c-1].map(y=>y.v||'').join('')))&&near(cells[c+1])))put(t,'USER',false,'cell-number');continue}
   if(what==='code'&&!Roles.formed(t.v)&&!Roles.asset(t.v)&&!Roles.odd(t.v)||what==='pair'&&!t.v.split('-').some(w=>Roles.theme(w)))continue;
   if((what==='code'||what==='person')&&(table||what==='person'||Roles.formed(t.v)||Roles.asset(t.v))){put(t,what==='person'||user===false&&host?'USER':'HOST',types.size+forms>1&&(what==='person'||Roles.formed(t.v)||Roles.asset(t.v)||types.size>1&&Roles.odd(t.v)),'cell-'+what);continue}
   if(table&&(!user||!host))put(t,what==='pair'||what==='theme'||user?'HOST':'USER',false,'cell-'+what);
  }
  if(table)expect(cells,types,put,event.test(line),t=>!!t.taken);
  else if(!host&&types.size>1){const i=cells.findIndex((c,i)=>c.length===1&&!c[0].type&&!c[0].sign&&!c[0].glued&&/[-_\d]/.test(c[0].v)&&thingLike(c[0].v)>1&&/^(?:PERSON|USER|IP|ORG)$/.test(cells[i+1]?.[0].type||cells[i-1]?.[0].type||''));if(i>=0)put(cells[i][0],'HOST',false,'next-to')}
 }
 // A record with an address, a person or a time but without a machine: the cell that looks most
 // like one. At most one per line, for the final check.
 const thingLike=v=>{
  if(v.length<3||v.length>32||Roles.file(v)||Roles.term(v)||Products.known(v)||Roles.port(v)||DomainNames.real(v))return 0;
  if(/^[A-Z]{2,6}-?\d{1,5}$/.test(v)||/^[A-Z]\d{1,2}-\d{2,3}$/.test(v))return Lexicon.certain(v.replace(/[-\d]+$/,''))?0:2;
  const w=v.toLowerCase().split(/[-_.]|(?<=[a-z])(?=\d)/).filter(p=>/^[a-z]{2,}$/.test(p));
  if(!w.length||!/^[a-z][a-z\d]*(?:[-_][a-z\d]+)*$/.test(v))return 0;
  const things=w.filter(x=>Roles.fixture(x)||NameThemes.has(x)).length,strong=w.filter(x=>Terms.strong(x)||Roles.technical(x)||Lexicon.certain(x)&&!Roles.fixture(x)).length;
  if(things)return strong>1?0:/[-_\d]/.test(v)?3-strong:2;
  return strong?0:/[-_]/.test(v)||/\d/.test(v)?2:kind(v)?1:0;
 };
 function expect(cells,types,put,people,taken){
  const stamp=c=>/^\d{4}-?\d\d-?\d\d|\d:\d\d|^\d\d?[-/.]\d\d?[-/.]\d{4}/.test(c.map(t=>t.v||'').join('')),one=c=>c.length===1&&!c[0].type&&!c[0].sign&&!c[0].glued?c[0]:null;
  if(!types.has('HOST')){
   let best=null,score=1;
   cells.forEach((c,i)=>{const t=one(c);if(!t)return;let n=thingLike(t.v);if(!n)return;const near=i&&cells[i-1].some(x=>/^(?:IP|MAC|USER)$/.test(x.type||''))||cells[i+1]?.some(x=>/^(?:IP|MAC|USER)$/.test(x.type||''));if(near)n+=.6;if(i&&stamp(cells[i-1])||!i)n+=.5;if(i===cells.length-1)n-=.5;if(n>score){score=n;best=t}});
   if(best&&score>=2)put(best,'HOST',false,'expected');
  }
  // Someone signed in or showed a pass, and nobody is named.
  if(!types.has('USER')&&people){
   let best=null,score=1.5;
   cells.forEach((c,i)=>{const t=one(c);if(!t||taken(t)||/^\d/.test(t.v)&&kind(t.v)!=='num'||!/^[\w.-]{3,24}$/.test(t.v)||Lexicon.certain(t.v)||Roles.file(t.v)||Products.known(t.v)||Roles.port(t.v)||Roles.term(t.v)&&!service(t.v)||/^[A-Z][a-z]+[A-Z]/.test(t.v)||Terms.strong(t.v.toLowerCase()))return;let n=personLike(t.v)||.8;if(cells[i-1]?.some(x=>/^(?:HOST|IP|PERSON)$/.test(x.type||''))||cells[i+1]?.some(x=>/^(?:HOST|IP|PERSON)$/.test(x.type||'')))n+=.8;if(i===cells.length-1)n-=.6;if(n>score){score=n;best=t}});
   if(best)put(best,'USER',false,'expected');
  }
 }
 // How much a value looks like the account of someone.
 const personLike=v=>{
  if(Roles.file(v)||Roles.term(v)&&!service(v)||Products.known(v)||Roles.port(v)||Lexicon.certain(v))return 0;
  const what=kind(v);
  if(what==='person'||service(v))return 3;
  if(what==='num')return 2;
  if(what==='code'&&!Roles.sited(v)&&!Roles.room(v)&&!Roles.asset(v))return /^[A-Z]/.test(v)?1:2;
  if(what==='word')return v.length<5?2:IC.isWord(v)?.5:1.5;
  return /^[a-z]{1,4}\d{3,6}$/.test(v)?2:0;
 };
 // The same for named values. fields: {key,value,start} of one record, types: what is masked in
 // it. Only names that nobody knows take part, because a known one judges its own value.
 function missing(fields,types){
  const out=[],free=fields.filter(f=>{const v=f.value.trim();if(!/^[\w.$-]{3,40}$/.test(v)||v[0]==='[')return false;const r=Roles.about(f.owner||f.key);return !r||r.neutral});
  const best=(like,least)=>{let top=null,score=least;for(const f of free){const n=like(f.value.trim(),f);if(n>score){score=n;top=f}}return top};
  if(!types.has('USER')){const f=best((v,f)=>/^\d+$/.test(v)?(Roles.personal(f.owner||f.key)?2:Roles.amount(f.owner||f.key)?0:1):personLike(v),1.4);if(f)out.push({start:f.start+f.value.indexOf(f.value.trim()),end:f.start+f.value.indexOf(f.value.trim())+f.value.trim().length,type:'USER',why:'missing-user'})}
  if(!types.has('HOST')){const f=best(v=>thingLike(v)+(kind(v)==='code'?.5:0),1.4);if(f&&!out.some(o=>o.start===f.start+f.value.indexOf(f.value.trim())))out.push({start:f.start+f.value.indexOf(f.value.trim()),end:f.start+f.value.indexOf(f.value.trim())+f.value.trim().length,type:'HOST',why:'missing-host'})}
  return out;
 }
 // A long number in running text that nothing explains. Used by the final judgement of a log.
 function open(text){
  const list=read(text,0,text.length,[],0);
  return list.some((t,i)=>{
   if(t.sign||t.glued||!number(t.v))return false;
   const n1=list[i+1],next=n1&&!n1.sign?n1.w:'';if(unit.test(next)&&next!=='van'&&next!=='of'||n1?.sign&&/^[%/*]$/.test(n1.v))return false;
   let b=i-1;while(b>=0&&(list[b].sign&&opens.test(list[b].v)||/^(?:nr|no|id|number|nummer|num)$/.test(list[b].w||'')))b--;
   const cue=b>=0&&!list[b].sign?list[b].w||'':'';
   if(cue&&/^(?:to|by|naar|met|with|from|van|at|op)$/.test(cue)&&quantity.test(list[b-1]?.w||''))return false;
   return !thing(cue);
  });
 }
 // Does the same number in another place stand on its own there? "port 58123" does not.
 const single=(text,start,end)=>{
  const before=/([\p{L}]+)?[ ]?([:=#"'(]*)[ ]?$/u.exec(text.slice(Math.max(0,start-32),start)),next=/^[ ]?([\p{L}]+|[%/*.:-](?=[\d\p{L}]))/u.exec(text.slice(end,end+20));
  return !/[=:]/.test(before?.[2]||'')&&!thing(fold(before?.[1]||''))&&!quantity.test(fold(before?.[1]||''))&&!measured.test(fold(next?.[1]||''))&&!/^[%/*.:-]/.test(next?.[1]||'');
 };
 // "Reduced by 70418" counts.
 const counting=before=>quantity.test((/([\p{L}]+)[ ](?:by|door|to|naar|met|with|from|van)[ ]?$/u.exec(before)||[])[1]?.toLowerCase()||'');
 return {find,missing,open,kind,counting,single,service,thingLike};
})();
