import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import {engine,run,mask,restore} from './engine.mjs'
const hidden=(text,...values)=>{const r=mask(text);for(const v of values)assert.ok(!r.text.includes(v),v+' visible in '+r.text);return r}
const kept=(text,...values)=>{const r=mask(text);for(const v of values)assert.ok(r.text.includes(v),v+' missing in '+r.text);return r}
// Assemble token shapes at runtime so secret scanners do not flag this file.
const aws='AK'+'IAIOSFODNN7EXAMPLE',gh='gh'+'p_16C7e42F292c6912E7710c838347Ae178B4a',jwt='ey'+'JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N'

test('vendor tokens are redacted without a field name',()=>{
  hidden(`key ${aws} token ${gh}\nslack ${'xo'+'xb-2948571-abcdefGHIJKL'}\n${jwt}`,aws,gh,'2948571',jwt)
})
test('private keys are redacted, also when truncated or escaped',()=>{
  const body='MIIEpAIBAAKCAQEA1x2y3z4a5b6c7d8e9f',head='-----BEGIN RSA PRIVATE '+'KEY-----',tail='-----END RSA PRIVATE '+'KEY-----'
  const r=hidden(`${head}\n${body}\n${body}\n${tail}\nuser=bob`,body)
  assert.equal(r.text.split('\n').length,5)
  hidden(`${head}\r\n${body}`,body)
  const j=hidden(JSON.stringify({k:`${head}\n${body}\n${tail}`}),body)
  JSON.parse(j.text)
})
test('command-line and URL credentials are redacted',()=>{
  hidden('mysql -h 10.0.0.5 -u root -pS3cretPw!','S3cretPw!')
  hidden('net use \\\\nas\\backup /user:CORP\\svc Welkom2026!','Welkom2026!')
  hidden('net user bob N3wPass! /add','N3wPass!')
  hidden('psexec \\\\srv -u adm -p Zomer26x cmd','Zomer26x')
  hidden('tool --password Hunter22 --verbose','Hunter22')
  hidden('curl -u svc:Pa55word https://a.example.com/x?sig=aBcD12%2Fxyz','Pa55word','aBcD12%2Fxyz')
  hidden('aws_secret_access_key = wJalrXUtnFEMI/K7MDENG','wJalrXUtnFEMI')
})
test('credential metadata and non-secrets stay readable',()=>{
  kept('token_type=Bearer\npassword_last_set=2026-01-01 TokenElevationType: %%1936','2026-01-01','%%1936')
  kept('mysql -u root -p hr_db','hr_db')
  kept('sudo: PWD=/srv/app ; COMMAND=/bin/ls','/srv/app','/bin/ls')
  kept('Basic Authentication failed','Authentication')
})
test('JSON scalars and structures survive masking',()=>{
  for(const s of ['{"user":null,"host":null,"src":"10.0.0.1"}','{"user":1001,"src":"10.0.0.1"}','{"token":true}','{"token":123456}',
    '{"user":{"name":"bob"},"host":{"name":"web01"}}','{"user":["bob"],"account":[1,2]}','{"a":-1,"user":-5}','{"account":null}\n{"account":"bob"}']){
    const r=mask(s);for(const line of r.text.split('\n'))JSON.parse(line)
    if(!s.includes('token'))assert.equal(restore(r),s)
  }
  assert.equal(JSON.parse(mask('{"user":null}').text).user,null)
})
test('a reused credential is redacted everywhere and never exported',()=>{
  const r=run('user=admin password=admin src=10.0.0.1')
  assert.equal(r.results[0].text,'user=[REDACTED] password=[REDACTED] src=[IP_001]')
  assert.ok(!JSON.stringify([r.seed,r.results[0].pairs]).includes('admin'))
  const two=run(['host=web01x src=10.0.0.1','login password=web01x'])
  assert.ok(!JSON.stringify([two.seed,two.results.map(x=>[x.text,x.pairs])]).includes('web01x'))
  hidden('password=Zomer2026 later typed Zomer2026 in the username box','Zomer2026')
})
test('Dutch personal data needs valid check digits or context',()=>{
  hidden('Jan, BSN 123456782, tel. 06-12345678, IBAN NL91 ABNA 0417 1643 00, Dorpsstraat 12, 5301 AB Zaltbommel, geboren 12-03-1984.',
    '123456782','06-12345678','0417 1643','Dorpsstraat 12','5301 AB','12-03-1984')
  hidden('bel +31 6 12345678 of 030-1234567','12345678','1234567')
  kept('BSN 123456789 iban NL00ABNA0417164300','123456789','NL00ABNA0417164300')
  kept('sessionid=0612345678 size 4096 KB port 51022 ts=1793606400 v=10.0.19041.1 Event 4624 TCP ok','0612345678','4096 KB','1793606400','4624 TCP','10.0.19041.1')
})
test('equal MAC addresses share a label in every notation',()=>{
  assert.equal(mask('mac=00:1a:2b:3c:4d:5e mac=00-1A-2B-3C-4D-5E mac=001a.2b3c.4d5e').text,'mac=[MAC_001] mac=[MAC_001] mac=[MAC_001]')
  const old=run('mac=00-1A-2B-3C-4D-5E',{},[],{labels:[['MAC/00:1a:2b:3c:4d:5e','[MAC_007]']],networks:[],counters:[['MAC_',7]]})
  assert.equal(old.results[0].text,'mac=[MAC_007]')
})
test('built-in Windows identities stay visible, personal ones do not',()=>{
  kept('User: NT AUTHORITY\\SYSTEM SID: S-1-5-18 group S-1-5-32-544','NT AUTHORITY\\SYSTEM','S-1-5-18','S-1-5-32-544')
  hidden('SID: S-1-5-21-1846-3219-4502-1101','S-1-5-21-1846')
  hidden('C:\\Users\\Piet Jansen\\Documents\\x.txt','Piet','Jansen')
})
test('exact restore keeps case, line endings and numbers',()=>{
  const s='src=10.0.0.1 USER=Bob user=bob host=WEB01\r\n{"ip":167772161,"user":42}\r\n x=10.0.0.1'
  assert.equal(restore(mask(s)),s)
})
test('the verifier finds leaks without help from the detectors',()=>{
  const scan=s=>engine.OutputVerifier.scan(s).map(f=>f.level+' '+f.type)
  assert.ok(scan(aws).includes('critical Token prefix'))
  assert.ok(scan('-----BEGIN PRIVATE '+'KEY-----\nMIIEpAIBAAKCAQEA1x2y3z').includes('critical Private key'))
  assert.ok(scan('seen 10[.]44[.]2[.]19').includes('high Obfuscated IP address'))
  assert.ok(scan('ip-10-44-2-19.internal').some(x=>/Address in a name|Domain name/.test(x)))
  assert.ok(scan('jan%40example.nl').includes('high Email address'))
  assert.ok(scan('Creds: ACMEX\\jvdberg failed').includes('high Windows account'))
  assert.ok(scan('powershell -enc SQBuAHYAbwBrAGUALQBXAGUAYgA=').includes('high Encoded command not inspected'))
  assert.deepEqual(scan('2026-11-02 08:12:44 [USER_001] password=[REDACTED] svchost.exe 9f86d081884c7d659a2feaa0c55ad015 T1003.001'),[])
  assert.deepEqual(scan('LogonSuccess eu-west-1 C:\\Windows\\System32\\cmd.exe EventID 4625 TLS1.2 port 443 Windows Server 2022 login.microsoftonline.com'),[])
})
test('regression samples keep their expected values (rules and embedded models)',()=>{
  const cases=JSON.parse(fs.readFileSync(new URL('./regression.json',import.meta.url)))
  const known=new Set(JSON.parse(fs.readFileSync(new URL('./embedded-misses.json',import.meta.url))))
  const bad=[]
  cases.forEach(({log,expected},i)=>{
    const hits=mask(log,{hybrid:true}).reviewSpans.map(s=>log.slice(s.start,s.end))
    for(const v of expected)if(!hits.includes(v)&&!known.has(i+1+':'+v))bad.push(i+1+' missed '+v)
    for(const v of new Set(hits))if(!expected.includes(v)&&!known.has(i+1+':+'+v))bad.push(i+1+' extra '+v)
  })
  assert.deepEqual(bad,[])
})
test('no credential survives in the SOC cases',()=>{
  const secret=/^(?:AKIA|wJal|ghp_|xoxb|eyJ|MIIE|S3cret|aBcD|ya29|9A8B|Zomer|Welkom)/
  for(const c of JSON.parse(fs.readFileSync(new URL('./soc-cases.json',import.meta.url),'utf8').replaceAll('{+}','')))
    for(const v of c.mask)if(secret.test(v))assert.ok(!mask(c.log).text.includes(v),c.id+': '+v)
})
test('long unbroken text is scanned in linear time',()=>{
  const n=60000
  for(const [name,text] of Object.entries({letters:'a'.repeat(n),digits:'1'.repeat(n),dots:'a.'.repeat(n/2),dash:'A1-'.repeat(n/3),base64:'QUJD'.repeat(n/4),pairs:'a='.repeat(n/2),slashes:'\\'.repeat(n)})){
    const start=performance.now();mask(text);const took=performance.now()-start
    assert.ok(took<3000,name+' took '+took.toFixed(0)+' ms')
  }
})
