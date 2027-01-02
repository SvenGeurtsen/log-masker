#!/usr/bin/env node
// Command line version for large files and automation. Same engine as the app.
import fs from 'node:fs'
import path from 'node:path'
import {spawn} from 'node:child_process'
import {parseArgs} from 'node:util'
import {fileURLToPath,pathToFileURL} from 'node:url'
import {engine} from './engine.mjs'
const {CaseTools,LogMasker,Sealing,RunStatus,ModelRun,TextInput}=engine
const here=path.dirname(fileURLToPath(import.meta.url)),version=fs.readFileSync(path.join(here,'VERSION'),'utf8').trim()
const codes=RunStatus.exitCodes
const help=`Log Masker ${version}

  node cli.mjs mask <file...> --out <folder> [options]
  node cli.mjs restore <masked file> --mapping <file.lmmap> --out <file>

Options for mask
  --profile full|vendor|team   Categories to leave visible (default full)
  --keep <file>                Indicators to keep visible, one per line
  --customers <file>           Customer names and aliases, one customer per line
  --terms <file>               Exact values to mask, one per line
  --mapping <folder>           Save an encrypted mapping per file in another folder
  --names <file>               Save which document number belongs to which file (private)
  --model off|auto|required    Local GLiNER model (default auto)
  --model-minutes <n>          Time limit for the model, 0 for none (default 10)
  --report <file.json>         Status, coverage and warnings without original values
  --unattended                 Allow exit code 0 when nothing is open
  --force                      Replace existing output, an existing report or list of names
The passphrase for mappings comes from LOG_MASKER_PASSPHRASE (12 characters or more).

Exit codes
  0  finished, only with --unattended, complete, without open warnings and only for
     sources and fields that Log Masker knows
  1  error
  2  output written, a person must review it
  3  blocked, a credential may still be readable, no output for that file
  4  the model is required but not available, nothing written
  5  incomplete or cancelled
No exit code proves that a text is anonymous.`
const profiles={full:'',vendor:'PUBLIC SPECIAL SERIAL GUID EVENT INSTANCE',team:'PRIVATE PUBLIC SPECIAL HOST FIREWALL SERIAL DOMAIN MAC SID GUID EVENT INSTANCE INCIDENT'}
const note=s=>process.stderr.write(s+'\n')
const partSize=4*1024*1024
// Up to this size a project runs exactly like in the app: as one whole.
const wholeSize=16*1024*1024
class ExitError extends RangeError{constructor(message,code){super(message);this.exitStatus=code}}

// Yield text in parts that end on a line break and never split a private key. A short
// rest without a line break stays with the part before it.
export function* parts(file,size=partSize){
  const fd=fs.openSync(file,'r'),buffer=Buffer.alloc(size)
  let rest='',held=null,decoder=null
  try{
    for(;;){
      const n=fs.readSync(fd,buffer,0,size,null)
      if(!decoder){const kind=TextInput.encoding(buffer.subarray(0,n));decoder=new TextDecoder(kind,{fatal:true,ignoreBOM:kind==='utf-8'})}
      rest+=decoder.decode(buffer.subarray(0,n),{stream:n>0})
      if(rest.includes('\0'))throw RangeError('A document is not a text file.')
      if(!n){if(held!==null&&rest.length<size/4){yield held+rest;return}if(held!==null)yield held;if(rest)yield rest;return}
      let cut=rest.lastIndexOf('\n')+1
      const key=rest.lastIndexOf('-----BEGIN ',cut)
      if(key>=0&&/^-----BEGIN [A-Z0-9 ]*PRIVATE KEY/.test(rest.slice(key,key+80))&&!rest.slice(key,cut).includes('-----END ')&&rest.length<16*size)cut=rest.lastIndexOf('\n',key)+1
      cut=wholeRow(rest,cut)
      if(cut){if(held!==null)yield held;held=rest.slice(0,cut);rest=rest.slice(cut)}
      else if(rest.length>64*1024*1024)throw RangeError('A single line is longer than 64 MiB.')
    }
  }finally{fs.closeSync(fd)}
}
// A quoted cell of a table can span lines. An odd number of quotes in front of a line break
// means that the break is inside such a cell, so the part ends on an earlier line.
function wholeRow(text,cut){
  if(!cut||!/^[^\r\n{}=]*[,;\t|]/.test(text))return cut
  let quotes=0;for(let i=text.indexOf('"');i>=0&&i<cut;i=text.indexOf('"',i+1))quotes++
  for(let at=cut;quotes%2&&at>1&&cut-at<262144;){
    const before=text.lastIndexOf('\n',at-2)+1;for(let i=text.indexOf('"',before);i>=0&&i<at;i=text.indexOf('"',i+1))quotes--
    if(!before)break;at=before;if(quotes%2===0)return at
  }
  return cut
}
// Later parts of a table need the header rows to know the columns.
function* tables(file,size){
  let header=null
  for(const text of parts(file,size)){
    if(header===null){
      const first=/^(?:#[^\r\n]*\r?\n)*[^\r\n]*(?:\r?\n|$)/.exec(text)[0],last=first.trimEnd().split('\n').at(-1)
      header=/^#fields/m.test(first)?first.slice(0,first.lastIndexOf('\n',first.length-2)+1):/[,;\t|]/.test(last)&&!/[{}=]/.test(last)&&first.split('\n').length<=2?first:'';yield {text,header:''}
    }else yield {text:header+text,header}
  }
}
const label=/\[[A-Z0-9]+_(?:IP)?\d{3,}\]/g

export async function connectModel(){
  const python=path.join(here,process.platform==='win32'?'.venv/Scripts/python.exe':'.venv/bin/python')
  if(!fs.existsSync(python)||!fs.existsSync(path.join(here,'models/gliner')))return null
  const child=spawn(python,['-u','server.py','--no-browser'],{cwd:here,stdio:['ignore','pipe','ignore']}),stop=()=>child.kill()
  try{
    const origin=await new Promise((ok,no)=>{
      const timer=setTimeout(()=>no(Error('timeout')),180000);let seen=''
      child.stdout.on('data',d=>{seen+=d;const m=/Open (http:\/\/[\d.:]+)/.exec(seen);if(m){clearTimeout(timer);ok(m[1])}});child.on('exit',()=>{clearTimeout(timer);no(Error('stopped'))});child.on('error',no)
    })
    if(!(await(await fetch(origin+'/health')).json()).length){stop();return null}
    return {stop,ask:async lines=>{
      const r=await fetch(origin+'/scan',{method:'POST',headers:{'Content-Type':'application/json','X-Log-Masker':'2',Origin:origin},body:JSON.stringify(lines),signal:AbortSignal.timeout(600000)})
      if(!r.ok)throw Error('Model request failed')
      const out=await r.json();if(!out.engines.length)throw Error('Model stopped');return out.hits
    }}
  }catch{stop();return null}
}

const extension=f=>/^\.(?:log|txt|json|jsonl|ndjson|csv|tsv|xml|evtx\.txt|cef|leef|out)$/i.test(path.extname(f))?path.extname(f).toLowerCase():'.txt'
const outputName=(f,i)=>'masked-'+String(i+1).padStart(3,'0')+extension(f)
const inside=(child,parent)=>{const r=path.relative(path.resolve(parent),path.resolve(child));return r===''||!r.startsWith('..')&&!path.isAbsolute(r)}
const temporaryName=/^\.log-masker-\d+-\d+\.part$/

// Masks files and returns a report without original values or file names.
// modelMode: off, auto or required. model: {ask} or null when it is not available.
export async function maskFiles(files,out,options={}){
  const {terms=[],mapping=null,passphrase='',model=null,modelMode=model?'auto':'off',minutes=10,size=partSize,whole=wholeSize,force=false,unattended=false,signal=null,...policy}=options
  if(!files.length)throw RangeError('No input files.')
  if(mapping&&passphrase.length<12)throw RangeError('Set LOG_MASKER_PASSPHRASE to at least 12 characters.')
  if(mapping&&(inside(mapping,out)||inside(out,mapping)))throw RangeError('Keep mappings outside the output folder. They reverse the masking.')
  const targets=files.map((f,i)=>({file:f,name:outputName(f,i),map:'mapping-'+String(i+1).padStart(3,'0')+'.lmmap'}))
  for(const [i,t] of targets.entries()){
    if(!fs.statSync(t.file).isFile())throw RangeError('Document '+(i+1)+' is not a file.')
    if(mapping&&fs.statSync(t.file).size>200*1024*1024)throw RangeError('Mappings support files up to 200 MiB. Split document '+(i+1)+' or leave out --mapping.')
    if(targets.some(x=>path.resolve(x.file)===path.resolve(out,t.name)))throw RangeError('The output would replace an input file. Choose another folder.')
  }
  if(modelMode==='required'&&!model)throw new ExitError('The local model is required but not available. Run the start script to install it.',codes.model)
  fs.mkdirSync(out,{recursive:true});if(mapping)fs.mkdirSync(mapping,{recursive:true})
  const old=targets.flatMap(t=>[path.join(out,t.name),...(mapping?[path.join(mapping,t.map)]:[])]).filter(f=>fs.existsSync(f))
  if(old.length&&!force)throw RangeError('The output folder already holds results ('+path.basename(old[0])+'). Choose an empty folder or use --force.')
  // Remove earlier results first, so an old file never passes for a new one.
  for(const f of old)fs.rmSync(f)
  // Leftovers of an interrupted run. Ours carry a fixed name.
  for(const f of fs.readdirSync(out))if(temporaryName.test(f))fs.rmSync(path.join(out,f),{force:true})

  const started=Date.now(),temporary=[],cleanup=()=>{for(const p of temporary)fs.rmSync(p,{force:true})}
  const until=minutes?started+minutes*60000:Infinity,stopped=()=>!!signal?.aborted,cancel=()=>{if(stopped())throw new ExitError('Cancelled. No new output was kept.',codes.incomplete)}
  const base={...policy,hybrid:true,mlCache:new Map(),answers:new Map(),unanswered:new Map(),model:{requested:modelMode!=='off',available:!!model,stopped:null,durationMs:0}}
  async function read(docs,extra={}){
    if(!model||base.model.stopped)return
    const wanted=CaseTools.plan(docs,terms,{...policy,...extra}).filter(p=>!base.answers.has(p.key)&&!base.unanswered.has(p.key)),t=Date.now()
    const r=await ModelRun.run(wanted,model.ask,{until,stop:stopped})
    for(const [k,v] of r.answers)base.answers.set(k,v);for(const [k,v] of r.unanswered)base.unanswered.set(k,v)
    base.model.durationMs+=Date.now()-t;base.model.stopped=r.stopped;cancel()
  }
  const documents=[],total=RunStatus.coverage()
  const add=(entry,r)=>{
    for(const [k,n] of Object.entries(r.counts))entry.masked[k]=(entry.masked[k]||0)+n
    entry.spans+=r.reviewSpans.length;entry.unknown||=r.unknownLine>0
    for(const g of r.findings){
      const key=g.severity+'/'+g.type,x=entry.findings.get(key)||{severity:g.severity,category:g.type,count:0,lines:[],places:[]};entry.findings.set(key,x);x.count+=g.count
      // The place in the masked file: line, column and length. Columns count UTF-16 units from 1.
      for(const i of g.items)if(x.lines.length<20){x.lines.push(i.line+entry.offset);x.places.push({line:i.line+entry.offset,column:i.start-r.text.lastIndexOf('\n',i.start-1),length:i.end-i.start})}
    }
  }
  const open=t=>{const p=path.join(out,'.log-masker-'+process.pid+'-'+temporary.length+'.part');temporary.push(p);return {part:p,fd:fs.openSync(p,'w'),entry:{target:t,masked:{},findings:new Map(),spans:0,offset:0,lines:0},text:[],pairs:new Map(),quoted:[],labels:0}}
  const countLines=s=>(s.match(/\n/g)||[]).length+(s&&!s.endsWith('\n')?1:0)
  const write=(o,text,r)=>{
    fs.writeSync(o.fd,text);add(o.entry,r)
    const n=countLines(text);o.entry.lines+=n;o.entry.offset+=n
    if(mapping){o.text.push(text);for(const q of r.quoted)o.quoted.push(q+o.labels);o.labels+=(text.match(label)||[]).length
      for(const [k,v] of r.pairs)if(v.length){const list=o.pairs.get(k)||[];for(const x of v)list.push(x);o.pairs.set(k,list)}}
  }
  const finished=[]
  try{
    const small=files.length<=CaseTools.limits.documents&&files.reduce((n,f)=>n+fs.statSync(f).size,0)<=whole
    if(small){
      const docs=files.map(f=>TextInput.decode(fs.readFileSync(f)));await read(docs)
      const snapshot=CaseTools.analyze(docs,terms,base);cancel()
      const done=CaseTools.finish(docs,snapshot,base);RunStatus.merge(total,snapshot.cover)
      done.results.forEach((r,i)=>{const o=open(targets[i]);finished.push(o);try{write(o,r.text,r)}finally{fs.closeSync(o.fd)}})
    }else{
      // Pass 1 analyses every part and collects what other parts need to know.
      const seen=new Map(),reserved=new Set();let secrets=new Set()
      const learn=(text,spans)=>{for(const s of spans){
        // A name found inside a longer one is a result of evidence, and no evidence itself.
        if(s.type==='SECRET'||s.hex||s.part||s.ml&&['PERSON','ORG'].includes(s.type)&&!(s.score>=.8))continue
        const v=text.slice(s.start,s.end);if(v.length<3||v.length>120)continue
        const kind=s.ml?'model':s.sure?'sure':'rule',k=kind+'/'+s.type+'/'+v,e=seen.get(k);if(e)e[3]++;else if(seen.size<500000)seen.set(k,[s.type,v,kind,1])
      }}
      for(const f of files)for(const {text} of tables(f,size)){
        for(const [x] of text.matchAll(label))reserved.add(x)
        await read([text]);cancel()
        const snap=CaseTools.analyze([text],terms,{...base,secretValues:secrets,reserved:[]});for(const s of snap.secrets)secrets.add(s);learn(text,snap.spans[0])
        await new Promise(ok=>setImmediate(ok));cancel()
      }
      const evidence=[...seen.values()].filter(([,v])=>!secrets.has(v))
      // Pass 2 masks with shared evidence and one set of labels. Model answers are reused.
      let seed=null
      for(const t of targets){
        const o=open(t);finished.push(o)
        try{
          for(const {text,header} of tables(t.file,size)){
            // Newly shared credentials change a pattern, so ask for what is still missing.
            await read([text],{secretValues:secrets})
            const snap=CaseTools.analyze([text],terms,{...base,secretValues:secrets,reserved,evidence},()=>{},seed);seed=snap.seed;RunStatus.merge(total,snap.cover)
            const r=CaseTools.finish([text],snap,base).results[0];let masked=r.text
            if(header){
              const rows=header.split('\n').length-1;let end=0;for(let i=0;i<rows;i++)end=masked.indexOf('\n',end)+1
              const used=masked.slice(0,end).match(label)||[];for(const x of used)r.pairs.find(([k])=>k===x)?.[1].shift()
              r.quoted=r.quoted.filter(q=>q>=used.length).map(q=>q-used.length);masked=masked.slice(end)
              for(const g of r.findings)for(const i of g.items)i.line-=rows
              total.lines-=rows
            }
            write(o,masked,r);await new Promise(ok=>setImmediate(ok));cancel()
          }
        }finally{fs.closeSync(o.fd)}
      }
    }
    const stats=RunStatus.summary(total,{embedded:true,model:base.model,documents:files.length,durationMs:Date.now()-started})
    if(stats.model.requested&&stats.model.available){stats.model.read=Math.min(stats.model.read,stats.lines)}
    for(const [i,o] of finished.entries()){
      const e=o.entry,findings=[...e.findings.values()],status=RunStatus.of(stats,findings.map(f=>({severity:f.severity,count:f.count})),e.spans,e.unknown)
      const target=path.join(out,e.target.name)
      if(status.exportable){
        if(mapping){
          const map=new Map([...o.pairs].map(([k,v])=>[k,v[0]]));map.originals=o.pairs;map.quoted=new Set(o.quoted)
          const sealed=await Sealing.seal(LogMasker.pack({text:o.text.join(''),mapping:map}),passphrase,'lmmap-1'),p=path.join(mapping,'.log-masker-'+process.pid+'-'+(1000+i)+'.part');temporary.push(p)
          fs.writeFileSync(p,sealed,{mode:0o600});fs.renameSync(p,path.join(mapping,e.target.map))
        }
        fs.renameSync(o.part,target)
      }
      documents.push({document:i+1,output:status.exportable?e.target.name:null,state:status.state,reasons:status.reasons,lines:e.lines,masked:e.masked,warnings:status.warnings,findings})
    }
    const all=documents.flatMap(d=>d.findings),status=RunStatus.of(stats,all,finished.reduce((n,o)=>n+o.entry.spans,0),finished.some(o=>o.entry.unknown))
    return {version,state:status.state,complete:status.complete,reasons:status.reasons,approval:'required',exitCode:RunStatus.exitCode(status,{unattended,modelRequired:modelMode==='required'}),coverage:stats,warnings:status.warnings,documents}
  }finally{cleanup()}
}
export async function restoreFile(masked,mapping,out,passphrase){
  if(fs.existsSync(out))throw RangeError('The output file already exists.')
  const text=fs.readFileSync(masked,'utf8'),json=await Sealing.unseal(fs.readFileSync(mapping),passphrase,'lmmap-1').catch(()=>{throw RangeError('Wrong passphrase or damaged mapping.')})
  let original;try{original=LogMasker.unpack(text,json)}catch{throw RangeError('This mapping belongs to another file, or the masked file was changed.')}
  fs.writeFileSync(out,original,{mode:0o600})
}
// The report and the list of names are written beside the output. They never replace a file
// that this command reads or writes, and replace another file only with --force.
function sideFiles(v,files){
  const id=f=>{const s=fs.statSync(f,{bigint:true,throwIfNoEntry:false});return s?s.dev+'/'+s.ino:null}
  const fold=f=>process.platform==='linux'?path.resolve(f):path.resolve(f).toLowerCase(),same=(a,b)=>fold(a)===fold(b)||id(a)!==null&&id(a)===id(b)
  const list=[['--report',v.report],['--names',v.names]].filter(([,f])=>f),used=[...files,v.keep,v.customers,v.terms].filter(Boolean)
  for(const [option,f] of list){
    if(used.some(x=>same(x,f)))throw RangeError(option+' would replace a file that this command reads. Choose another path.')
    if(files.some((x,i)=>same(path.join(v.out,outputName(x,i)),f)))throw RangeError(option+' has the name of an output file. Choose another path.')
    if(v.mapping&&inside(f,v.mapping))throw RangeError('Keep '+option+' outside the folder with mappings.')
    if(option==='--names'&&inside(f,v.out))throw RangeError('Keep the list of names outside the output folder. It holds the original file names.')
    const now=fs.statSync(f,{throwIfNoEntry:false})
    if(now&&!now.isFile())throw RangeError(option+' needs the path of a file.')
    if(now&&!v.force)throw RangeError('The file for '+option+' already exists. Choose another path or use --force.')
    if(!inside(f,v.out)&&!fs.statSync(path.dirname(path.resolve(f)),{throwIfNoEntry:false})?.isDirectory())throw RangeError('The folder for '+option+' does not exist.')
  }
  if(list.length>1&&same(v.report,v.names))throw RangeError('Use different files for --report and --names.')
  return (f,text,more={})=>{fs.mkdirSync(path.dirname(path.resolve(f)),{recursive:true});fs.writeFileSync(f,text,{flag:v.force?'w':'wx',...more})}
}
const stateText={ready:'Ready for review','review-required':'Review required',partial:'Partial coverage','model-unavailable':'Model unavailable: rules and built-in models only','rules-only':'Rules only',cancelled:'Cancelled',blocked:'BLOCKED: a credential may still be readable'}
async function main(){
  const {values:v,positionals:[command,...files]}=parseArgs({allowPositionals:true,options:{out:{type:'string'},profile:{type:'string',default:'full'},keep:{type:'string'},customers:{type:'string'},terms:{type:'string'},mapping:{type:'string'},names:{type:'string'},model:{type:'string',default:'auto'},'model-minutes':{type:'string',default:'10'},report:{type:'string'},unattended:{type:'boolean'},force:{type:'boolean'},help:{type:'boolean'},version:{type:'boolean'}}})
  const passphrase=process.env.LOG_MASKER_PASSPHRASE||''
  if(v.version){console.log(version);return 0}
  if(v.help||!command){console.log(help);return 0}
  if(command==='restore'){
    if(files.length!==1||!v.mapping||!v.out)throw RangeError('Use: restore <masked file> --mapping <file.lmmap> --out <file>')
    await restoreFile(files[0],v.mapping,v.out,passphrase);note('Restored. This file contains original values.');return 0
  }
  if(command!=='mask'||!files.length||!v.out)throw RangeError('Use: mask <file...> --out <folder>. See --help.')
  if(!Object.hasOwn(profiles,v.profile))throw RangeError('Unknown profile '+v.profile+'.')
  if(!['off','auto','required'].includes(v.model)||!(Number(v['model-minutes'])>=0))throw RangeError('Check the --model options.')
  const read=f=>f?TextInput.decode(fs.readFileSync(f)).replace(/^\uFEFF/,''):''
  const visible=Object.fromEntries(profiles[v.profile].split(' ').filter(Boolean).map(k=>[k,false]))
  const save=sideFiles(v,files)
  const abort=new AbortController(),stop=()=>{note('Stopping and cleaning up...');abort.abort()}
  process.once('SIGINT',stop);process.once('SIGTERM',stop)
  const model=v.model==='off'?null:await connectModel()
  try{
    const report=await maskFiles(files,v.out,{...visible,keep:read(v.keep),customerNames:read(v.customers),terms:read(v.terms).split(/\r?\n/).filter(Boolean),mapping:v.mapping||null,passphrase,model,modelMode:v.model,minutes:Number(v['model-minutes']),force:!!v.force,unattended:!!v.unattended,signal:abort.signal})
    if(v.report)save(v.report,JSON.stringify(report,null,1)+'\n')
    if(v.names)save(v.names,JSON.stringify(files.map((f,i)=>({document:i+1,output:report.documents[i].output,file:path.basename(f)})),null,1)+'\n',{mode:0o600})
    for(const d of report.documents)note(`Document ${d.document}: ${stateText[d.state]}. ${d.lines} lines, ${Object.values(d.masked).reduce((a,b)=>a+b,0)} values masked, ${d.warnings.critical+d.warnings.high+d.warnings.medium} open warnings.${d.output?' '+d.output:' No output written.'}`)
    const c=report.coverage;note(`Read by built-in models: ${c.embedded.percent}% of ${c.lines} lines. GLiNER: ${!c.model.requested?'not used':!c.model.available?'not available':c.model.percent+'%'+(c.model.stopped?' ('+c.model.stopped+')':'')}.`)
    note('Read every output before you share it.');return report.exitCode
  }finally{model?.stop()}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(fs.realpathSync(process.argv[1])).href)
  main().then(c=>{process.exitCode=c},e=>{
    const text=e instanceof RangeError||e.code?.startsWith?.('ERR_PARSE')?e.message:e.code==='ENOENT'?'An input file was not found.':e.code==='ERR_ENCODING_INVALID_ENCODED_DATA'?'A file is not valid UTF-8 or UTF-16 text. Save it as UTF-8 first.':'Unexpected '+(e.constructor?.name||'error')+'.'
    note('Error: '+text);process.exitCode=e.exitStatus||codes.error
  })
