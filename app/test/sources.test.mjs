import test from 'node:test'
import assert from 'node:assert/strict'
import {run,mask,restore,engine} from './engine.mjs'
const out=(s,o)=>mask(s,o).text
// Every line must work without any model.
const lines={
 'Windows text':['\tAccount Name:\t\tpjansen\r\n\tAccount Domain:\t\tVELDHUIS\r\n\tWorkstation Name:\tNLUTR-WS114','\tAccount Name:\t\t[USER_001]\r\n\tAccount Domain:\t\t[DOMAIN_001]\r\n\tWorkstation Name:\t[HOST_001]'],
 'Windows flattened':['Account Name: pjansen Account Domain: VELDHUIS Logon ID: 0x3E7','Account Name: [USER_001] Account Domain: [DOMAIN_001] Logon ID: 0x3E7'],
 'Windows empty field':['Account Name:\t\t-\nAccount Domain:\t\t-\nLogon Type: 3','Account Name:\t\t-\nAccount Domain:\t\t-\nLogon Type: 3'],
 'Windows XML':['<Computer>dc02.veld.example</Computer><Data Name="TargetUserName">pjansen</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">10.4.2.9</Data>','<Computer>[HOST_001]</Computer><Data Name="TargetUserName">[USER_001]</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">[IP_001]</Data>'],
 'Defender':['{"DeviceName":"ws114","AccountName":"pjansen","InitiatingProcessAccountName":"system","FileName":"rundll32.exe"}','{"DeviceName":"[HOST_001]","AccountName":"[USER_001]","InitiatingProcessAccountName":"system","FileName":"rundll32.exe"}'],
 'Entra':['{"userDisplayName":"Sanne Bakker","location":{"city":"Zaltbommel"},"deviceDetail":{"displayName":"LT-SB"},"appDisplayName":"Office 365"}','{"userDisplayName":"[PERSON_001]","location":{"city":"[LOCATION_001]"},"deviceDetail":{"displayName":"[HOST_001]"},"appDisplayName":"Office 365"}'],
 'ECS':['{"host":{"name":"web01"},"user":{"name":"mvisser","domain":"VELD"},"event":{"action":"login"}}','{"host":{"name":"[HOST_001]"},"user":{"name":"[USER_001]","domain":"[DOMAIN_001]"},"event":{"action":"login"}}'],
 'ECS dotted':['{"user.name":"mvisser","host.name":"web01","event.action":"login"}','{"user.name":"[USER_001]","host.name":"[HOST_001]","event.action":"login"}'],
 'Escaped JSON':['{"message":"{\\"AccountName\\":\\"pjansen\\"}"}','{"message":"{\\"AccountName\\":\\"[USER_001]\\"}"}'],
 'CEF':['Nov  2 09:01:10 cef01 CEF:0|V|P|1|2|Port scan|5|suser=Piet Jansen shost=WS114 act=blocked','Nov  2 09:01:10 [HOST_001] CEF:0|V|P|1|2|Port scan|5|suser=[USER_001] shost=[HOST_002] act=blocked'],
 'sshd':['Nov  2 03:14:07 web3 sshd[22]: Accepted publickey for mvisser from 10.4.2.3 port 40112 ssh2','Nov  2 03:14:07 [HOST_001] sshd[22]: Accepted publickey for [USER_001] from [IP_001] port 40112 ssh2'],
 'sudo':['Nov  2 03:15:02 web3 sudo:  mvisser : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/bin/ls','Nov  2 03:15:02 [HOST_001] sudo:  [USER_001] : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/bin/ls'],
 'RFC 5424':['<34>1 2026-11-02T22:14:15.003Z mail7 su 77 ID47 - text','<34>1 2026-11-02T22:14:15.003Z [HOST_001] su 77 ID47 - text'],
 'Cisco ASA':['Nov 02 2026 09:01:10 asa1 : %ASA-6-113039: Group <STAFF> User <pjansen> IP <84.2.1.7> AnyConnect','Nov 02 2026 09:01:10 [HOST_001] : %ASA-6-113039: Group <STAFF> User <[USER_001]> IP <[IP_001]> AnyConnect'],
 'LDAP':['CN=Sanne Bakker,OU=Finance,DC=veldhuis,DC=local','CN=[PERSON_001],OU=Finance,DC=[DOMAIN_001],DC=local'],
 'LDAP computer':['CN=WS114,OU=Computers,DC=veldhuis,DC=local','CN=[HOST_001],OU=Computers,DC=[DOMAIN_001],DC=local'],
 'Connection string':['Server=sql01,1433;Database=hr;User Id=hr_app;Password=Zomer2026;','Server=[HOST_001],1433;Database=hr;User Id=[USER_001];Password=[REDACTED];'],
 'Dutch CSV':['Tijd;Gebruiker;Werkstation;Actie\n09:01;pjansen;WS114;aanmelden mislukt','Tijd;Gebruiker;Werkstation;Actie\n09:01;[USER_001];[HOST_001];aanmelden mislukt'],
 'TSV':['TimeGenerated\tComputer\tAccount\tActivity\n09:01\tdc02\tVELD\\pjansen\t4625','TimeGenerated\tComputer\tAccount\tActivity\n09:01\t[HOST_001]\t[DOMAIN_001]\\[USER_001]\t4625']
}
for(const [name,[input,want]] of Object.entries(lines))test(name,()=>{
  assert.equal(out(input),want);assert.equal(restore(mask(input)).replaceAll('[REDACTED]','Zomer2026'),input)
})
test('sources found by the evaluation stay covered',()=>{
  assert.equal(out('10.1.1.1 - dijks22 [12/Nov/2026:07:14:33 +0100] "GET / HTTP/1.1" 401'),'[IP_001] - [USER_001] [12/Nov/2026:07:14:33 +0100] "GET / HTTP/1.1" 401')
  assert.match(out('11,11/12/26,07:14:33,Renew,10.1.1.1,PC1,733A4686424D,'),/,\[MAC_001\],$/)
  assert.equal(out('Het wachtwoord is gereset naar Winter1396#, account dijks22 is geblokkeerd'),'Het wachtwoord is gereset naar [REDACTED], account [USER_001] is geblokkeerd')
  assert.equal(out('{"eventType":"user.session.start","signature_id":2024897}'),'{"eventType":"user.session.start","signature_id":2024897}')
  assert.equal(out('Laptop LT-SALES-12 mist KB-5031 en CVE-2026-1234, SHA-256 klopt'),'Laptop [HOST_001] mist KB-5031 en CVE-2026-1234, SHA-256 klopt')
})
test('rewritten addresses share the label of the plain form',()=>{
  assert.equal(out('a 10[.]4[.]2[.]9 b 10.4.2.9 c ip-10-4-2-9.internal d 9.2.4.10.in-addr.arpa'),'a [IP_001] b [IP_001] c ip-[IP_001].internal d [IP_001].in-addr.arpa')
  assert.equal(out('p.j@veld.example p.j%40veld.example p.j[@]veld[.]example'),'[EMAIL_001] [EMAIL_001] [EMAIL_001]')
  assert.match(out('seq 2026-11-02 v1-2-3-4 build 1_2_3'),/2026-11-02 v1-2-3-4 build 1_2_3/)
})
test('one label per host and per account',()=>{
  assert.equal(out('host=ws1 fqdn=WS1.veld.example user=WS1$'),'host=[HOST_001] fqdn=[HOST_001] user=[HOST_001]')
  assert.equal(out('user=pjansen upn=pjansen@veld.example VELD\\pjansen'),'user=[USER_001] upn=[USER_001] [DOMAIN_001]\\[USER_001]')
})
test('ambiguous names are never joined',()=>{
  const h=out('host=www a=www.alpha.example b=www.beta.example');assert.equal(new Set(h.match(/\[[A-Z]+_\d+\]/g)).size,3)
  const u=out('user=jan a=jan@alpha.example b=jan@beta.example');assert.equal(new Set(u.match(/\[[A-Z]+_\d+\]/g)).size,3)
})
test('links hold across files and saved labels',()=>{
  const a=run(['host=ws1','ws1.veld.example is down']);assert.deepEqual(a.results.map(r=>r.text),['host=[HOST_001]','[HOST_001] is down'])
  assert.equal(run('ws1.veld.example',{},[],a.seed).results[0].text,'[HOST_001]')
  assert.equal(run('host=ws1',{},[],a.seed).results[0].text,'host=[HOST_001]')
})
test('known identities are found again in free text',()=>{
  assert.equal(out('user=p.jansen7\nTicket: p.jansen7 belde over srv\nC:\\x\\p.jansen7.txt'),'user=[USER_001]\nTicket: [USER_001] belde over srv\nC:\\x\\p.jansen7.txt'.replace('p.jansen7.txt','p.jansen7.txt'))
  assert.equal(out('user=table\nthe table is full'),'user=[USER_001]\nthe table is full')
})
test('keep-list leaves indicators visible but never credentials',()=>{
  const r=mask('dst=185.220.101.4 src=10.0.0.1 url=https://c2.bad.example/x password=Zomer2026',{keep:'185.220.101.0/24\nhxxps://bad[.]example'})
  assert.equal(r.text,'dst=185.220.101.4 src=[IP_001] url=https://c2.bad.example/x password=[REDACTED]')
  assert.deepEqual(r.findings.filter(f=>/IP|DOMAIN/.test(f.type)),[])
})
test('an AI answer restores the most used spelling',()=>{
  const b=run('user=pjansen\nuser=pjansen\nupn=pjansen@veld.example')
  assert.equal(engine.CaseTools.smart('Reset [USER_001]',b.results).preview,'Reset pjansen')
})
test('a cue inside a longer name does not split it',()=>{
  assert.equal(out('Renew,10.1.1.1,PCQWER-501.veld.example,x').replace(/\[(?:HOST|DOMAIN)_\d+\]/,'<name>'),'Renew,[IP_001],<name>,x')
})
test('names in tickets, letters and chats end where the name ends',()=>{
  assert.equal(out('Contactpersoon: Bas Vermeer, locatie: Utrecht'),'Contactpersoon: [PERSON_001], locatie: [LOCATION_001]')
  assert.equal(out('Namens Stichting Duinlicht. Meer volgt.'),'Namens [ORG_001]. Meer volgt.')
  assert.equal(out('[13:58] Pieter van Dam\nHoi, kun je bellen?'),'[13:58] [PERSON_001]\nHoi, kun je bellen?')
  assert.equal(out('Beste Oumaima,\nBedankt.\n\nMet vriendelijke groet,\nR. de Boer\n'),'Beste [PERSON_001],\nBedankt.\n\nMet vriendelijke groet,\n[PERSON_002]\n')
})
test('layouts of proxy, database, backup, cloud and monitoring logs',()=>{
  assert.equal(out('1796379164.221    120 10.1.1.1 TCP_TUNNEL/200 5000 CONNECT cloud.veld.example:443 fergusx HIER_DIRECT/9.9.9.9 -'),'1796379164.221    120 [IP_001] TCP_TUNNEL/200 5000 CONNECT [DOMAIN_001]:443 [USER_001] HIER_DIRECT/[IP_002] -')
  assert.equal(out('#fields\tts\tuser\thostname\n1.1\tfergus\tws1'),'#fields\tts\tuser\thostname\n1.1\t[USER_001]\t[HOST_001]')
  assert.equal(out('src_user_name:"Jan de Boer (jdboer)"; action:"Drop"'),'src_user_name:"[PERSON_001] ([USER_001])"; action:"Drop"')
  assert.equal(out('"arn":"arn:aws:sts::123456789012:assumed-role/Admin/jdboer"'),'"arn":"arn:aws:sts::[ACCOUNT_001]:assumed-role/Admin/[USER_001]"')
  assert.equal(out('Processing srvmail02 Error: refused. Creds: ACMEX\\\\jdboer'),'Processing [HOST_001] Error: refused. Creds: [DOMAIN_001]\\\\[USER_001]')
  assert.equal(out('server veldhuis.nl down, see schemas.microsoft.com and setup.exe'),'server [DOMAIN_001] down, see schemas.microsoft.com and setup.exe')
})
const inner={user:'jdboer',host:'LT-VELD-5',src_ip:'10.44.2.19',password:'Zomer2026!',email:'j.boer@veld.example',login:'VELDHUIS\\tvisser',id:4711,msg:'Mislukt\nUser: rsmit\nHost: LT-VELD-9'}
const hidden=['jdboer','LT-VELD-5','10.44.2.19','Zomer2026!','j.boer@','tvisser','rsmit','LT-VELD-9']
for(const [name,line] of [['a JSON string',JSON.stringify(inner)],['JSON inside JSON',JSON.stringify({log:JSON.stringify(inner)+'\n',stream:'stdout'})],['JSON inside JSON inside JSON',JSON.stringify({event:JSON.stringify({message:JSON.stringify(inner)})})]])
  test('fields after a line break are found in '+name,()=>{
    const r=run(line).results[0]
    for(const v of hidden)assert.ok(!r.text.includes(v),v+' in '+r.text)
    JSON.parse(r.text);assert.ok(r.text.includes('4711'))
  })
test('a Windows event inside JSON is masked like the plain event',()=>{
  const event='An account failed to log on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-21-1004336348-1177238915-682003330-1104\r\n\tAccount Name:\t\tjdboer\r\n\tAccount Domain:\t\tVELDHUIS\r\n\r\nNetwork Information:\r\n\tWorkstation Name:\tLT-VELD-5\r\n\tSource Network Address:\t10.44.2.19'
  assert.equal(JSON.parse(out(JSON.stringify({Message:event}))).Message,out(event))
})
test('escapes in JSON never break the file and never become an account',()=>{
  for(const l of [String.raw`{"name":"Jos\u00e9 Garcia"}`,String.raw`{"m":"kolom\twaarde\nregel"}`,String.raw`{"a":"pa://","b":["@"]}`,String.raw`{"to\u004a":"wa\te"}`])assert.equal(out(l),l)
  assert.equal(out(String.raw`{"m":"door VELD\\jdboer\nklaar"}`),String.raw`{"m":"door [DOMAIN_001]\\[USER_001]\nklaar"}`)
  assert.equal(out(String.raw`{"p":"D:\\Data\\new\\map"}`),String.raw`{"p":"D:\\Data\\new\\map"}`)
})
test('the final check also reads JSON inside JSON',()=>{
  const check=text=>engine.OutputCheck.run(text,{}).map(f=>f.severity+' '+f.type),plain=check('x\nPassword: Zomer2026!')
  assert.deepEqual(plain,['high Possible password'])
  assert.deepEqual(check(JSON.stringify({log:JSON.stringify({msg:'x\nPassword: Zomer2026!'})})),plain)
  assert.deepEqual(check(JSON.stringify({log:JSON.stringify({password:'Zomer2026!'})})),plain)
})
test('a message reads the same in every container that log systems use',()=>{
  const event='Aanmelden mislukt\r\nAccount Name:\t\tjdboer\r\nWorkstation Name:\tLT-VELD-5\r\nSource Network Address:\t10.44.2.19\r\nPassword: Zomer2026!\r\nuser="rsmit"',j=JSON.stringify,cell=x=>'time,raw\n2026-12-12,"'+x.replaceAll('"','""')+'"',literal=event.replace(/\r/g,'\\r').replace(/\n/g,'\\n').replace(/\t/g,'\\t')
  const shapes={json:j({m:event}),pretty:j({a:{m:event},b:[1,event]},null,2),syslog:'Dec 12 08:14:14 h1x app[1]: '+j({m:event}),'csv with json':cell(j({m:event})),csv:cell(event),xml:'<Event><Message>'+event.replaceAll('"','&quot;')+'</Message></Event>',literal:'msg='+literal,url:'data='+encodeURIComponent(event)}
  for(const [name,text] of Object.entries(shapes)){
    const masked=out(text);for(const v of ['jdboer','LT-VELD-5','10.44.2.19','Zomer2026!','rsmit'])assert.ok(!masked.includes(v)&&!masked.includes(encodeURIComponent(v)),name+': '+v+' in '+masked)
    if(name==='json'||name==='pretty')JSON.parse(masked)
  }
})
test('paths and addresses are no escapes',()=>{
  for(const l of ['C:\\Windows\\new\\net.exe started','D:\\tools\\run\\temp','GET /a%20b/c?x=1&amp;y=2 200','ratio 40%, 3% of 22%'])assert.equal(out(l),l)
})
