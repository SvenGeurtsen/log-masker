#!/usr/bin/env node
// Command line version for large files and automation. Same engine as the app.
import fs from 'node:fs'
import path from 'node:path'
import {spawn} from 'node:child_process'
import {parseArgs} from 'node:util'
import {fileURLToPath,pathToFileURL} from 'node:url'
import {engine} from './engine.mjs'
const here=path.dirname(fileURLToPath(import.meta.url))
const help=`Log Masker ${fs.readFileSync(path.join(here,'VERSION'),'utf8').trim()}

  node cli.mjs mask <file...> --out <folder> [options]
  node cli.mjs restore <masked file> --mapping <file.lmmap> --out <file>

Options for mask
  --profile full|vendor|team   Categories to leave visible (default full)
  --keep <file>                Indicators to keep visible, one per line
  --customers <file>           Customer names and aliases, one customer per line
  --terms <file>               Exact values to mask, one per line
  --mapping                    Also save an encrypted mapping per file
  --model off|auto|required    Local GLiNER model (default auto)
  --model-minutes <n>          Time limit for the model (default 10)
  --report <file.json>         Counts and warnings without original values
The passphrase comes from LOG_MASKER_PASSPHRASE (12 characters or more).

Exit codes: 0 no warnings, 2 output needs review, 3 possible credential left, no
output written, 1 error. Always check the output before sharing it.`
const profiles={full:'',vendor:'PUBLIC SPECIAL SERIAL GUID EVENT INSTANCE',team:'PRIVATE PUBLIC SPECIAL HOST FIREWALL SERIAL DOMAIN MAC SID GUID EVENT INSTANCE INCIDENT'}
const note=s=>process.stderr.write(s+'\n')
const partSize=4*1024*1024

// Yield text in parts that end on a line break and never split a private key.
export function* parts(file,size=partSize){
  const fd=fs.openSync(file,'r'),decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}),buffer=Buffer.alloc(size)
  let rest=''
  try{
    for(;;){
      const n=fs.readSync(fd,buffer,0,size,null)
      rest+=decoder.decode(buffer.subarray(0,n),{stream:n>0})
      if(rest.includes('\0'))throw RangeError('Not a UTF-8 text file: '+path.basename(file))
      if(!n){if(rest)yield rest;return}
      let cut=rest.lastIndexOf('\n')+1
      const key=rest.lastIndexOf('-----BEGIN ',cut)
      if(key>=0&&/^-----BEGIN [A-Z0-9 ]*PRIVATE KEY/.test(rest.slice(key,key+80))&&!rest.slice(key,cut).includes('-----END ')&&rest.length<16*size)cut=rest.lastIndexOf('\n',key)+1
      if(cut){yield rest.slice(0,cut);rest=rest.slice(cut)}
      else if(rest.length>64*1024*1024)throw RangeError('A single line is longer than 64 MiB: '+path.basename(file))
    }
  }finally{fs.closeSync(fd)}
}
// Later parts of a table need the header row to know the columns.
function* tables(file,size){
  let header=null
  for(const text of parts(file,size)){
    if(header===null){
      const first=/^[^\r\n]*(?:\r?\n|$)/.exec(text)[0]
      header=/[,;\t|]/.test(first)&&!/[{}=]/.test(first)?first:'';yield {text,header:''}
    }else yield {text:header+text,header}
  }
}
const label=/\[[A-Z0-9]+_(?:IP)?\d{3,}\]/g

async function connectModel(mode){
  if(mode==='off')return null
  const python=path.join(here,process.platform==='win32'?'.venv/Scripts/python.exe':'.venv/bin/python')
  if(!fs.existsSync(python)||!fs.existsSync(path.join(here,'models/gliner'))){
    if(mode==='required')throw RangeError('The local model is not installed. Run the start script first.')
    note('Local model not installed. Using rules and embedded models.');return null
  }
  const child=spawn(python,['-u','server.py','--no-browser'],{cwd:here,stdio:['ignore','pipe','ignore']})
  const origin=await new Promise((ok,no)=>{
    let seen='';child.stdout.on('data',d=>{seen+=d;const m=/Open (http:\/\/[\d.:]+)/.exec(seen);if(m)ok(m[1])});child.on('exit',()=>no(RangeError('The local model did not start.')))
  })
  const ready=await(await fetch(origin+'/health')).json()
  if(!ready.length){child.kill();if(mode==='required')throw RangeError('The local model could not be loaded.');note('Local model unavailable. Using rules and embedded models.');return null}
  return {stop:()=>child.kill(),ask:async lines=>{
    const r=await fetch(origin+'/scan',{method:'POST',headers:{'Content-Type':'application/json','X-Log-Masker':'2',Origin:origin},body:JSON.stringify(lines)})
    if(!r.ok)throw Error('Model request failed')
    const out=await r.json();if(!out.engines.length)throw Error('Model stopped');return out.hits
  }}
}

export async function maskFiles(files,out,options={}){
  const {CaseTools,LogMasker,Sealing}=engine
  const {terms=[],mapping=false,passphrase='',model=null,minutes=10,size=partSize,...policy}=options
  if(mapping&&passphrase.length<12)throw RangeError('Set LOG_MASKER_PASSPHRASE to at least 12 characters.')
  const names=new Set()
  for(const f of files){
    const n=path.basename(f).toLowerCase();if(names.has(n))throw RangeError('Two input files share the name '+n+'.');names.add(n)
    if(path.resolve(f)===path.resolve(out,path.basename(f)))throw RangeError('The output folder must differ from the input folder.')
    if(mapping&&fs.statSync(f).size>200*1024*1024)throw RangeError('Mappings support files up to 200 MiB. Split the file or leave out --mapping.')
  }
  // Pass 1 collects identities, credentials and label-like text from every part.
  let evidence=new Set(),secrets=new Set();const reserved=new Set()
  for(const f of files)for(const {text} of tables(f,size)){
    for(const [x] of text.matchAll(label))reserved.add(x)
    const r=CaseTools.process([text],terms,{...policy,hybrid:false,secretValues:secrets,reserved:[]})
    for(const s of r.secrets)secrets.add(s)
    for(const [k] of r.seed.labels)if(/^(?:USER|HOST|DOMAIN|EMAIL|FIREWALL|SERIAL)\//.test(k))evidence.add(k)
  }
  // A credential must not return as an identity.
  for(const s of secrets)for(const t of ['USER','HOST','DOMAIN','EMAIL'])evidence.delete(t+'/'+s.toLowerCase())
  evidence=[...evidence]
  // Pass 2 masks with one shared set of labels.
  let seed=null;const mlCache=new Map(),answers=new Map(),until=Date.now()+minutes*60000
  const report={files:[],model:model?'complete':'off',distinctLines:0,modelLines:0},temporary=[]
  fs.mkdirSync(out,{recursive:true})
  try{
    for(const f of files){
      const name='masked-'+path.basename(f),target=path.join(out,name),part=target+'.part',fd=fs.openSync(part,'w');temporary.push(part)
      const entry={file:path.basename(f),lines:0,masked:{},warnings:{},blocked:false},texts=[],pairs=new Map(),quoted=[];let offset=0
      try{
        for(const {text,header} of tables(f,size)){
          if(model){
            const wanted=CaseTools.plan([text],terms,{...policy}).filter(p=>!answers.has(p.key));report.distinctLines+=wanted.length
            for(let i=0;i<wanted.length;i+=32){
              if(Date.now()>until){report.model='partial';break}
              const some=wanted.slice(i,i+32),lines=some.map(p=>p.line.length>16384?'':p.line)
              try{const hits=await model.ask(lines);some.forEach((p,k)=>answers.set(p.key,{slots:p.slots,hits:hits[k]}));report.modelLines+=some.length}
              catch{report.model='partial';break}
            }
          }
          const b=CaseTools.process([text],terms,{...policy,hybrid:true,secretValues:secrets,reserved,evidence,mlCache,answers},()=>{},seed)
          seed=b.seed;const r=b.results[0];let masked=r.text
          if(header){
            const skip=masked.slice(0,masked.indexOf('\n')+1),used=skip.match(label)||[]
            for(const x of used){const p=r.pairs.find(([k])=>k===x);p?.[1].shift()}
            r.quoted=r.quoted.filter(q=>q>=used.length).map(q=>q-used.length);masked=masked.slice(skip.length)
          }
          fs.writeSync(fd,masked)
          entry.lines+=(masked.match(/\n/g)||[]).length+(masked&&!masked.endsWith('\n')?1:0)
          for(const [k,n] of Object.entries(r.counts))entry.masked[k]=(entry.masked[k]||0)+n
          for(const g of r.findings){entry.warnings[g.type]=(entry.warnings[g.type]||0)+g.count;if(g.status==='Blocked')entry.blocked=true}
          if(mapping){
            texts.push(masked);const labels=(masked.match(label)||[]).length
            for(const q of r.quoted)quoted.push(q+offset);offset+=labels
            for(const [k,v] of r.pairs)if(v.length){const list=pairs.get(k)||[];for(const x of v)list.push(x);pairs.set(k,list)}
          }
        }
      }finally{fs.closeSync(fd)}
      report.files.push(entry);entry.output=entry.blocked?null:name
      if(entry.blocked)continue
      if(mapping){
        const map=new Map([...pairs].map(([k,v])=>[k,v[0]]));map.originals=pairs;map.quoted=new Set(quoted)
        fs.writeFileSync(target+'.lmmap',await Sealing.seal(LogMasker.pack({text:texts.join(''),mapping:map}),passphrase,'lmmap-1'),{mode:0o600})
      }
      fs.renameSync(part,target)
    }
  }finally{for(const p of temporary)fs.rmSync(p,{force:true})}
  report.exitCode=report.files.some(f=>f.blocked)?3:report.model==='partial'||report.files.some(f=>Object.keys(f.warnings).length)?2:0
  return report
}
export async function restoreFile(masked,mapping,out,passphrase){
  const {LogMasker,Sealing}=engine
  const text=fs.readFileSync(masked,'utf8'),json=await Sealing.unseal(fs.readFileSync(mapping),passphrase,'lmmap-1').catch(()=>{throw RangeError('Wrong passphrase or damaged mapping.')})
  fs.writeFileSync(out,LogMasker.unpack(text,json),{mode:0o600})
}
async function main(){
  const {values:v,positionals:[command,...files]}=parseArgs({allowPositionals:true,options:{out:{type:'string'},profile:{type:'string',default:'full'},keep:{type:'string'},customers:{type:'string'},terms:{type:'string'},mapping:{type:'boolean'},model:{type:'string',default:'auto'},'model-minutes':{type:'string',default:'10'},report:{type:'string'},help:{type:'boolean'},...(process.argv[2]==='restore'?{mapping:{type:'string'}}:{})}})
  const passphrase=process.env.LOG_MASKER_PASSPHRASE||''
  if(v.help||!command){console.log(help);return 0}
  if(command==='restore'){
    if(files.length!==1||!v.mapping||!v.out)throw RangeError('Use: restore <masked file> --mapping <file.lmmap> --out <file>')
    await restoreFile(files[0],v.mapping,v.out,passphrase);note('Restored. This file contains original values.');return 0
  }
  if(command!=='mask'||!files.length||!v.out)throw RangeError('Use: mask <file...> --out <folder>. See --help.')
  if(!(v.profile in profiles))throw RangeError('Unknown profile '+v.profile+'.')
  if(!['off','auto','required'].includes(v.model)||!(Number(v['model-minutes'])>0))throw RangeError('Check the --model options.')
  const read=f=>f?fs.readFileSync(f,'utf8').replace(/^\uFEFF/,''):''
  const visible=Object.fromEntries(profiles[v.profile].split(' ').filter(Boolean).map(k=>[k,false]))
  const model=await connectModel(v.model)
  try{
    const report=await maskFiles(files,v.out,{...visible,keep:read(v.keep),customerNames:read(v.customers),terms:read(v.terms).split(/\r?\n/).filter(Boolean),mapping:!!v.mapping,passphrase,model,minutes:Number(v['model-minutes'])})
    if(v.report)fs.writeFileSync(v.report,JSON.stringify(report,null,1)+'\n')
    for(const f of report.files)note(f.file+': '+f.lines+' lines, '+Object.values(f.masked).reduce((a,b)=>a+b,0)+' values masked, '+Object.values(f.warnings).reduce((a,b)=>a+b,0)+' warnings'+(f.blocked?'. BLOCKED: possible credential left, no output written':''))
    if(report.model==='partial')note('The local model covered '+report.modelLines+' of '+report.distinctLines+' distinct lines.')
    note('Check the output before sharing it.');return report.exitCode
  }finally{model?.stop()}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(fs.realpathSync(process.argv[1])).href)
  main().then(c=>{process.exitCode=c},e=>{note('Error: '+(e instanceof RangeError||e.code?.startsWith?.('ERR_PARSE')?e.message:e.code==='ENOENT'?'File not found: '+e.path:e.code==='ERR_ENCODING_INVALID_ENCODED_DATA'?'The file is not valid UTF-8.':e.constructor.name));process.exitCode=1})
