// A company or a domain that is known in one place may not stay readable inside a longer
// name in another place. And the lines of PAN-OS, whose cells only mean something by their
// position. All names are made up. The order of the cells is that of the PAN-OS 11 guide,
// "Syslog Field Descriptions" (DECRYPTION: 11.0).
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {engine,run} from './engine.mjs'
import {maskFiles} from '../cli.mjs'
const {CaseTools,LogMasker,OutputCheck}=engine
const view=(text,options={},terms=[])=>{const b=run(text,{hybrid:true,...options},terms),r=b.results[0];assert.equal([].concat(text).map((t,i)=>LogMasker.restore(b.results[i].text,CaseTools.mapping(b.results[i]))).join('\0'),[].concat(text).join('\0'),'restore');return {b,r,flags:r.findings.filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>r.text.slice(i.start,i.end)))}}
const gone=(text,...names)=>{const {r}=view(text);for(const n of names)assert.ok(!r.text.toLowerCase().includes(n.toLowerCase()),n+' in '+r.text);return r}

test('a known domain is masked inside joined names, whatever joins them',()=>{
  const first='user=tarnholt\\jvermond action=allow\n'
  for(const name of ['UIA07_EAST4_TARNHOLT','TARNHOLT-VPN-Policy','vpn_tarnholt_prod','grp.Tarnholt.admins','TarnholtProd','vpnTarnholt','TARNHOLT2','D:\\data\\tarnholt_rapport.pdf','SSID Tarnholt-Guest','WiFiTarnholt :: ch100 :: ok','charon: 09[CFG] <IPSec_TARNHOLT_0937|807> selected','TARNHOLT'])gone(first+'rule='+name+' action=allow','tarnholt')
  assert.equal(view(first+'rule=TARNHOLT-VPN-Policy action=allow').r.text.split('\n')[1],'rule=[DOMAIN_001]-VPN-Policy action=allow','the same label as the domain')
  // The other order, and another file of the project.
  gone('rule=TARNHOLT-VPN-Policy action=allow\nuser=tarnholt\\jvermond','tarnholt')
  const two=run(['user=tarnholt\\jvermond action=allow','policy TARNHOLT-VPN-Policy matched'],{hybrid:true}).results
  assert.ok(!/tarnholt/i.test(two[1].text),two[1].text)
})
test('a full domain, an address, an organization and an alias give their short name',()=>{
  gone('mail from jvermond@velmora.example\npolicy VELMORA-Outbound matched','velmora')
  gone('host=ws1.velmora.example\nshare \\\\fs01\\velmora_finance','velmora')
  gone('company="Velmora Techniek B.V." user=jvermond\ngroup=grp-velmora-beheer','velmora')
  const r=view('Ticket for Q7X\nrule=Q7X_inbound action=allow\nrule=vpn-q7x-01',{customerNames:'Q7X | Q7X Systems'}).r
  assert.ok(!/q7x/i.test(r.text),r.text)
})
test('ordinary and technical words are no company inside another word',()=>{
  // The short name of these domains is a word that logs use for other things.
  for(const [domain,text] of [['office','rule=office-365-login action=allow'],['corp','zone=corp-wifi action=allow'],['mail','queue=mail-outbound size=12'],['local','policy local-users applied'],['prod','job prod-backup-daily finished'],['cloud','app=cloud-storage action=allow']]){
    const out=view('user='+domain+'\\jvermond\n'+text).r.text.split('\n')[1];assert.equal(out,text)
  }
  // Part of an unrelated word.
  const {r}=view('user=eiken\\jvermond\nmeubel eikenhout besteld en gereikende hand');assert.ok(r.text.includes('eikenhout')&&r.text.includes('gereikende'),r.text)
  // Public mail providers say nothing about a company.
  assert.ok(view('from=jan.vos@gmail.com\nrule=gmail-block action=deny').r.text.includes('gmail-block'))
})
test('a name with a hyphen counts, and a word of computing gives a warning',()=>{
  for(const name of ['BRUGMORA-TECH-VPN-Policy','vpn_brugmora-tech_prod'])gone('user=brugmora-tech\\jvermond\nrule='+name,'brugmora')
  const {r,flags}=view('user=delta\\jvermond action=allow\nrule=DELTA-VPN-Policy action=allow');assert.ok(!r.text.includes('DELTA')||flags.includes('DELTA'),r.text)
  // The same word in lower case is mostly the word itself.
  assert.deepEqual(view('user=delta\\jvermond action=allow\njob=delta-sync action=allow').flags,[])
})
test('one name has one label, on its own and inside longer names',()=>{
  for(const text of ['company=Velmora user=jvermond\nrule=VELMORA-VPN share velmora_data','Facturen_Velmora;billing@velmora.test;Rapport Velmora 2207\ncompany=VELMORA','mail from jvermond@velmora.example\n"organisation": "Velmora",\nrule=Velmora-VPN job=sync_velmora','company=Velmora Techniek;status=ok\ntenant=Velmora action=allow\nrule=VELMORA-VPN']){
    const {r}=view(text),labels=[...text.matchAll(/(?<![@.])velmora(?![.]| T)/gi)].map(m=>r.reviewSpans.find(s=>s.start<=m.index&&s.end>m.index)?.label);assert.ok(labels.every(Boolean),r.text);assert.equal(new Set(labels).size,1,r.text)
  }
  // Two companies that share a first word keep their own labels.
  const {r}=view('company="Velmora Techniek";status=ok\ncompany="Velmora Zorg";status=ok\nrule=VELMORA-VPN');assert.equal(new Set(r.reviewSpans.map(s=>s.label)).size,3,r.text)
})
test('files that are read in parts give the same labels as the app',async t=>{
  const d=fs.mkdtempSync(path.join(os.tmpdir(),'log masker joined '));t.after(()=>fs.rmSync(d,{recursive:true,force:true}))
  const filler=i=>Array.from({length:12},(_,k)=>'10:'+(10+k)+' status=ok bytes='+(i*100+k)).join('\n'),same=x=>{const n=new Map();return x.replace(/\[([A-Z0-9]+)_\d+\]/g,(l,k)=>k+(n.get(l)??n.set(l,n.size).get(l)))}
  for(const [i,lines] of [['rule=TARNHOLT-VPN-Policy action=allow','dst=portal.tarnholt.example status=ok','job sync_tarnholt_daily state=ok'],['agent UIA07_EAST4_TARNHOLT status=ok','user=tarnholt\\jvermond','mail from=jvermond@tarnholt.example']].entries()){
    const text=lines.map((l,k)=>l+'\n'+filler(k)).join('\n'),f=path.join(d,i+'.log');fs.writeFileSync(f,text)
    const r=await maskFiles([f],path.join(d,'out'+i),{whole:0,size:300}),out=fs.readFileSync(path.join(d,'out'+i,r.documents[0].output),'utf8')
    assert.ok(!/tarnholt/i.test(out),out);assert.equal(same(out),same(run(text,{hybrid:true}).results[0].text))
  }
})
test('names of fields stay, and the check points at what stays readable',()=>{
  for(const text of ['<tarnholt_id>5</tarnholt_id>','<a tarnholt-id="5"/>','tarnholt_id=5','<tarnholt-data version="2"/>'])assert.ok(view('user=tarnholt\\jvermond\n'+text).r.text.endsWith(text),view('user=tarnholt\\jvermond\n'+text).r.text)
  const {r}=view('{"user":"tarnholt\\\\jvermond","tarnholt_id":5}');assert.ok(JSON.parse(r.text))
  const check=(text,known)=>OutputCheck.run(text,{dictionary:new Map(Object.entries(known).map(([v,type])=>[v,{type,exact:null}]))}).filter(f=>f.severity!=='info').flatMap(f=>f.items.map(i=>text.slice(i.start,i.end)))
  assert.deepEqual(check('rule=TARNHOLT-VPN-Policy action=allow',{tarnholt:'DOMAIN'}),['TARNHOLT'])
  assert.deepEqual(check('agent UIA07_EAST4_VELMORA ok',{'velmora.example':'DOMAIN'}),['VELMORA'])
  // Glued to other letters: too uncertain to mask, and worth a look.
  assert.deepEqual(check('container tarnholtprod started',{tarnholt:'DOMAIN'}),['tarnholt'])
  assert.deepEqual(check('zone corp-wifi and office-365',{corp:'DOMAIN',office:'DOMAIN'}),[])
})
test('a company that stays in the name of a rule never gives the status ready',()=>{
  const b=run('user=tarnholt\\jvermond action=allow\nrule=TARNHOLT-VPN-Policy action=allow',{hybrid:true})
  assert.ok(!/tarnholt/i.test(b.results[0].text))
  const off=run('user=tarnholt\\jvermond action=allow\nrule=TARNHOLT-VPN-Policy action=allow',{hybrid:true,keep:'nothing.example'});assert.ok(!/tarnholt/i.test(off.results[0].text))
})

const formats={
  USERID:'future,receive,serial,type,subtype,future,generated,vsys,ip,user,SOURCE,event,repeat,timeout,sport,dport,datasource,datasourcetype,seq,flags,dg,dg,dg,dg,vsysname,DEVICE,vsysid,factor,time,number,hex,user,tag,hires,origin,future,cluster',
  SYSTEM:'future,receive,serial,type,subtype,future,generated,vsys,event,object,future,future,module,severity,description,seq,flags,dg,dg,dg,dg,vsysname,DEVICE,future,future,hires',
  CONFIG:'future,receive,serial,type,subtype,future,generated,HOST,vsys,command,admin,client,result,path,seq,flags,dg,dg,dg,dg,vsysname,DEVICE,devicegroup,comment,future,hires',
  AUTHENTICATION:'future,receive,serial,type,subtype,future,generated,vsys,ip,user,normal,object,policy,repeat,number,vendor,logaction,profile,description,clienttype,event,number,seq,flags,dg,dg,dg,dg,vsysname,DEVICE,vsysid,protocol,uuid,hires,word,word,word,word,word,word,HOST,mac,region,future,agent,number,cluster',
  HIPMATCH:'future,receive,serial,type,subtype,future,generated,user,vsys,HOST,os,ip,hip,repeat,hiptype,future,future,seq,flags,dg,dg,dg,dg,vsysname,DEVICE,vsysid,ip6,uuid,future,mac,hires,cluster',
  IPTAG:'future,receive,serial,type,subtype,future,generated,vsys,ip,tag,event,repeat,timeout,SOURCE,datasourcetype,word,seq,flags,dg,dg,dg,dg,vsysname,DEVICE,vsysid,hires,cluster',
  GLOBALPROTECT:'future,receive,serial,type,subtype,future,generated,vsys,event,stage,word,word,user,region,HOST,ip,ip6,ip,ip6,uuid,future,version,os,version,repeat,future,future,future,status,future,number,word,number,portal,seq,flags,hires,word,number,number,future,gateway,dg,dg,dg,dg,vsysname,DEVICE,vsysid,cluster',
  CORRELATION:'future,receive,serial,type,subtype,future,generated,ip,user,vsys,word,severity,dg,dg,dg,dg,vsysname,DEVICE,vsysid,word,number,description'
}
const cell={future:'0',receive:'2026/11/14 07:42:10',generated:'2026/11/14 07:42:09',time:'2026/11/14 07:42:08',serial:'013201001237',subtype:'login',vsys:'vsys1',ip:'10.1.2.3',user:'tarnholt\\jvermond',normal:'jvermond',admin:'kdeboer7',SOURCE:'UIA07_EAST4_VELDMARK',HOST:'QLT-88213',event:'0',repeat:'1',timeout:'3600',sport:'0',dport:'0',datasource:'agent',datasourcetype:'',seq:'7311460902213340155',flags:'0x8000000000000000',dg:'31',vsysname:'',DEVICE:'KRNFW0415',vsysid:'1',factor:'',number:'1',hex:'0x0',tag:'',hires:'2026-11-14T07:42:10.204+01:00',cluster:'',object:'',module:'general',severity:'informational',description:'"Connection established, all good"',command:'commit',client:'Web',result:'Succeeded',path:'rulebase security',devicegroup:'',comment:'',policy:'default-auth',vendor:'',logaction:'default',profile:'radius-main',clienttype:'Captive Portal',protocol:'PAP',uuid:'6f0e6c6a-0c1f-4c7c-9a7e-1d2c3b4a5f60',word:'',mac:'00:11:22:33:44:55',region:'NL',agent:'',os:'Windows',hip:'disk-encryption',hiptype:'object',ip6:'::',tag2:'',stage:'tunnel',version:'6.2.4',status:'success',portal:'gp-portal',gateway:'gp-gateway',origin:''}
const line=(type,more={})=>formats[type].split(',').map(k=>k==='type'?type:(more[k]??cell[k])).join(',')
test('every cell of a PAN-OS line that names a machine or an account is masked',()=>{
  for(const type of Object.keys(formats)){
    const has=k=>formats[type].split(',').includes(k),hide=['KRNFW0415','013201001237'];if(has('SOURCE'))hide.push('UIA07_EAST4_VELDMARK');if(has('HOST'))hide.push('QLT-88213');if(has('user'))hide.push('jvermond','tarnholt');if(has('admin'))hide.push('kdeboer7')
    for(const text of [line(type),line(type)+'\n'+line(type),'Nov 14 07:42:10 logsink01 '+line(type).replace(/^0/,'1')]){
      const {r}=view(text);for(const v of hide)assert.ok(!r.text.includes(v),type+' '+v+' in '+r.text)
      for(const v of ['2026/11/14 07:42:09','0x8000000000000000','vsys1',type])if(formats[type].includes('flags')||v!=='0x8000000000000000')assert.ok(r.text.includes(v),type+' lost '+v+' in '+r.text)
    }
  }
  // The same label for the account in every line, and for the firewall.
  const both=view(line('USERID')+'\n'+line('SYSTEM')).r.text.split('\n'),label=s=>s.match(/\[(?:FIREWALL|HOST)_\d+\]/g).at(-1);assert.equal(label(both[0]),label(both[1]))
})
test('an export with names of columns gives the same result',()=>{
  const head='Receive Time,Serial #,Type,Threat/Content Type,Generate Time,Virtual System,Source address,User,Data Source Name,Event ID,Data Source,Device Name'
  const r=gone(head+'\n2026/11/14 07:42:10,013201001237,USERID,login,2026/11/14 07:42:09,vsys1,10.1.2.3,tarnholt\\jvermond,UIA07_EAST4_VELDMARK,0,agent,KRNFW0415','veldmark','KRNFW0415','jvermond')
  assert.equal(r.text.split('\n')[0],head);assert.match(r.text.split('\n')[1],/,\[HOST_\d+\],0,agent,/)
})
