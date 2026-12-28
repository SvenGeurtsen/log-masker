// Synthetic, labelled documents in two sets of log sources: first and second. {TYPE:value} marks a sensitive value and
// {KEEP:value} a value that must stay readable. Usage: node eval/generate.mjs [seed] [count] [first|second]
// Names, sources and layouts deliberately differ from the unit tests.
import {pathToFileURL} from 'node:url'
export function generate(seed=1,count=240,set='first'){
  let state=seed>>>0||1
  const rnd=()=>{state=Math.imul(state^state>>>15,state|1);state^=state+Math.imul(state^state>>>7,state|61);return((state^state>>>14)>>>0)/4294967296}
  let tick=seed*7919
  const next=()=>{tick=(tick+0x6D2B79F5)|0;state=tick;return rnd()}
  const pick=a=>a[Math.floor(next()*a.length)],int=(a,b)=>a+Math.floor(next()*(b-a+1))
  const first={nl:['Maartje','Sjoerd','Aylin','Thijs','Naima','Gijs','Roos','Ibrahim','Femke','Joris','Samira','Klaas','Merel','Emre','Liesbeth'],
    en:['Oliver','Priyanka','Callum','Nkechi','Hannah','Tomasz','Bethany','Rashid','Imogen','Declan','Mei','Gareth','Yusuf','Freya','Marcus']}
  const last={nl:['Verhoeven','van der Meulen','Dijkstra','Yildiz','Bouzid','de Graaf','Hoogland','Smits','El Amrani','ten Brink','Kuipers','Postma'],
    en:['Whitfield','Okafor','Pemberton','Sharma','Kowalski','Hargreaves','Lindqvist','Rahman','Fairbanks','Osborne','Chen','McAllister']}
  const orgs={nl:['Zorggroep Rivierenland','Bakkerij Van Loon','Gemeente Oudewater','Stichting De Wilgen','Technisch Bureau Kramer','Waterschap Noorderzijl'],
    en:['Brackenridge Mutual','Tidewater Freight','Oakhollow Clinics','Merriweather Foods','Stonebridge Rail','Halcyon Textiles']}
  const cities={nl:['Apeldoorn','Venlo','Middelburg','Hoogeveen','Roermond','Gouda'],en:['Sheffield','Tacoma','Dundee','Raleigh','Swansea','Boise']}
  const make=lang=>{
    const f=pick(first[lang]),l=pick(last[lang]),org=pick(orgs[lang]),slug=org.split(' ').at(-1).toLowerCase()
    const user=pick([f[0]+l.replace(/ /g,''),f+'.'+l.replace(/ /g,''),l.replace(/ /g,'').slice(0,5)+int(10,99)]).toLowerCase()
    return {name:f+' '+l,user,org,slug,mail:user+'@'+slug+'.example',city:pick(cities[lang]),host:pick(['LT-','SRV-','PC','VDI-'])+slug.slice(0,4).toUpperCase()+'-'+int(10,999),
      ip:'10.'+int(1,250)+'.'+int(1,250)+'.'+int(1,250),pub:pick([37,81,145,213])+'.'+int(1,250)+'.'+int(1,250)+'.'+int(1,250),fqdn:pick(['app','mail','erp','file'])+int(1,9)+'.'+slug+'.example',
      secret:pick(['Lente','Winter','Dragon','Falcon'])+int(1000,9999)+pick(['!','#','?']),guid:[8,4,4,4,12].map(n=>Array.from({length:n},()=>int(0,15).toString(16)).join('')).join('-'),port:String(int(20000,60000)),key:'AK'+'IA'+Array.from({length:16},()=>pick([...'ABCDEFGHJKLMNPQRSTUVWXYZ234567'])).join('')}
  }
  const sources={
    cloudtrail:p=>`{"eventSource":"signin.amazonaws.com","eventName":"{KEEP:ConsoleLogin}","userIdentity":{"type":"IAMUser","userName":"{USER:${p.user}}","accessKeyId":"{SECRET:${p.key}}"},"sourceIPAddress":"{IP:${p.pub}}","errorMessage":null}`,
    okta:p=>`{"eventType":"{KEEP:user.session.start}","actor":{"type":"User","alternateId":"{EMAIL:${p.mail}}","displayName":"{PERSON:${p.name}}"},"client":{"ipAddress":"{IP:${p.pub}}","geographicalContext":{"city":"{LOCATION:${p.city}}"}},"outcome":{"result":"{KEEP:FAILURE}"}}`,
    ual:p=>`{"Operation":"{KEEP:New-InboxRule}","UserId":"{EMAIL:${p.mail}}","ClientIP":"{IP:${p.pub}}:${p.port}","Parameters":[{"Name":"ForwardTo","Value":"{EMAIL:x${p.mail}}"}],"MailboxOwnerUPN":"{EMAIL:${p.mail}}"}`,
    suricata:p=>`{"event_type":"alert","src_ip":"{IP:${p.ip}}","src_port":${p.port},"dest_ip":"{IP:${p.pub}}","alert":{"signature_id":{KEEP:2024897},"signature":"{KEEP:ET USER_AGENTS Go HTTP Client User-Agent}"},"tls":{"sni":"{DOMAIN:${p.fqdn}}"}}`,
    postfix:p=>`Nov 12 07:14:0${int(1,9)} {HOST:${p.host}} postfix/smtp[${int(100,9999)}]: 4Wx1: to=<{EMAIL:${p.mail}}>, relay={DOMAIN:${p.fqdn}}[{IP:${p.ip}}]:25, status={KEEP:bounced}`,
    apache:p=>`{IP:${p.pub}} - {USER:${p.user}} [12/Nov/2026:07:14:33 +0100] "{KEEP:GET /intranet/login.php} HTTP/1.1" {KEEP:401} 512 "-" "{KEEP:Mozilla/5.0}"`,
    auditd:p=>`type=USER_LOGIN msg=audit(1794464073.1:77): pid={KEEP:991} uid=0 acct="{USER:${p.user}}" exe="{KEEP:/usr/sbin/sshd}" hostname={HOST:${p.host}} addr={IP:${p.ip}} terminal=ssh res={KEEP:failed}`,
    dhcp:p=>`{KEEP:11},11/12/26,07:14:33,Renew,{IP:${p.ip}},{HOST:${p.host}}.{DOMAIN:${p.slug}.example},{MAC:${[1,2,3,4,5,6].map(()=>int(16,255).toString(16).toUpperCase()).join('')}},`,
    globalprotect:p=>`1,2026/11/12 07:14:33,{SERIAL:0${int(10000000000,19999999999)}},GLOBALPROTECT,0,2561,2026/11/12 07:14:33,vsys1,gateway-auth,login,SAML,,{USER:${p.user}},NL,{HOST:${p.host}},{IP:${p.pub}},0.0.0.0,{KEEP:failure}`,
    powershell:p=>`{KEEP:Start-Process} -FilePath C:\\Users\\{USER:${p.user}}\\AppData\\Local\\Temp\\{KEEP:setup.exe}; {KEEP:New-PSDrive} -Root \\\\{HOST:${p.host}}\\data; $p='{SECRET:${p.secret}}'`,
    zscaler:p=>`datetime=2026-11-12 07:14:33\tuser={EMAIL:${p.mail}}\taction={KEEP:Blocked}\turl={DOMAIN:${p.fqdn}}/a/b\tclientIP={IP:${p.ip}}\tdepartment=Finance\tdevicehostname={HOST:${p.host}}`,
    kerberos:p=>`A Kerberos authentication ticket (TGT) was requested. Account Information: Account Name: {USER:${p.user}} Supplied Realm Name: {DOMAIN:${p.slug.toUpperCase()}} User ID: {SID:S-1-5-21-${int(1e8,9e8)}-${int(1e8,9e8)}-${int(1e8,9e8)}-${int(1000,9999)}} Client Address: ::ffff:{IP:${p.ip}} Result Code: {KEEP:0x18}`,
    ticket:(p,lang)=>lang==='nl'?pick([
      `{PERSON:${p.name}} van {ORG:${p.org}} belde vanochtend. De {KEEP:laptop} {HOST:${p.host}} start niet meer op na de update.`,
      `Gesproken met {PERSON:${p.name}} ({ORG:${p.org}}, {LOCATION:${p.city}}). Account {USER:${p.user}} is {KEEP:geblokkeerd} na vijf pogingen.`,
      `Terugbellen: {PERSON:${p.name}}, 06-{PHONE:${int(10000000,99999999)}}. Zegt dat {KEEP:de phishingmail} ook bij collega's binnenkwam.`,
      `Het wachtwoord is gereset naar {SECRET:${p.secret}} en doorgegeven aan {PERSON:${p.name}}.`]):pick([
      `{PERSON:${p.name}} from {ORG:${p.org}} called this morning. The {KEEP:laptop} {HOST:${p.host}} fails to boot after the update.`,
      `Spoke to {PERSON:${p.name}} ({ORG:${p.org}}, {LOCATION:${p.city}}). Account {USER:${p.user}} is {KEEP:locked} after five attempts.`,
      `The password was reset to {SECRET:${p.secret}} and shared with {PERSON:${p.name}}.`,
      `{PERSON:${p.name}} confirmed {KEEP:the phishing email} also reached colleagues in {LOCATION:${p.city}}.`])
  }
  // Written after the rules for v14 were finished. Results were recorded once, without tuning.
  const second={
    zeek:p=>`{"ts":1794464073.12,"id.orig_h":"{IP:${p.ip}}","id.resp_h":"{IP:${p.pub}}","method":"{KEEP:POST}","host":"{DOMAIN:${p.fqdn}}","uri":"{KEEP:/api/v2/upload}","username":"{USER:${p.user}}"}`,
    checkpoint:p=>`time=1794464073|hostname={HOST:${p.host}}|product={KEEP:SmartDefense}|src={IP:${p.ip}}|dst={IP:${p.pub}}|src_user_name={USER:${p.user}}|action={KEEP:Prevent}`,
    messagetrace:p=>`"2026-11-12T07:14:33","{EMAIL:${p.mail}}","{EMAIL:info@${p.slug}.example}","{KEEP:Factuur november}","{KEEP:Quarantined}","{IP:${p.pub}}"`,
    esxi:p=>`2026-11-12T07:14:33.120Z {HOST:${p.host}} Hostd: [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 991 : User {USER:${p.user}}@{IP:${p.ip}} {KEEP:logged in} as VMware-client/8.0`,
    mysql:p=>`20261112 07:14:33,{HOST:${p.host}},{USER:${p.user}},{IP:${p.ip}},44,0,{KEEP:FAILED_CONNECT},,,1045`,
    veeam:p=>`[12.11.2026 07:14:33] <01> {KEEP:Error}    Failed to connect to host {HOST:${p.host}}. Account: [{DOMAIN:${p.slug.toUpperCase()}}\\{USER:${p.user}}]. Access is denied.`,
    teams:p=>`[07:14] {PERSON:${p.name}}: ik kan niet bij \\\\{HOST:${p.host}}\\{KEEP:administratie}, mijn nummer is +31 6 {PHONE:${int(10000000,99999999)}}`,
    handover:(p,lang)=>lang==='nl'?`Dienstoverdracht: melding van {ORG:${p.org}} loopt nog. {PERSON:${p.name}} levert morgen de {KEEP:firewallconfiguratie} aan. Locatie {LOCATION:${p.city}}.`:`Shift handover: the {ORG:${p.org}} case is still open. {PERSON:${p.name}} will send the {KEEP:firewall config} tomorrow. Site {LOCATION:${p.city}}.`
  }
  if(set==='second'){for(const k of Object.keys(sources))delete sources[k];Object.assign(sources,second)}
  const names=Object.keys(sources),docs=[]
  for(let i=0;i<count;i++){
    const source=names[i%names.length],lang=next()<.5?'nl':'en'
    const text=Array.from({length:['ticket','teams','handover'].includes(source)?1:3},()=>sources[source](make(lang),lang)).join('\n')
    const spans=[];let log='',at=0
    for(const m of text.matchAll(/\{([A-Z]+):((?:[^{}])*)\}/g)){log+=text.slice(at,m.index);spans.push({type:m[1],start:log.length,end:log.length+m[2].length});log+=m[2];at=m.index+m[0].length}
    docs.push({id:source+'-'+i,source,lang,log:log+text.slice(at),spans})
  }
  return docs
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)
  for(const d of generate(Number(process.argv[2]||1),Number(process.argv[3]||240),process.argv[4]))console.log(JSON.stringify(d))
