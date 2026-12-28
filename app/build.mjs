// Bundle the engine and UI into one offline HTML file with a hash-based CSP.
// Usage: node build.mjs [--check file] compares the result with an existing bundle.
import fs from 'node:fs'
import {createHash} from 'node:crypto'
const root=new URL('./src/',import.meta.url)
const read=f=>fs.readFileSync(new URL(f,root),'utf8').replace(/\r\n/g,'\n')
// Each group becomes one script element. Order matters: later files use earlier ones.
export const groups=JSON.parse(read('engine/order.json'))
export const engineCode=()=>groups.map(g=>g.map(f=>read('engine/'+f+'.js')).join('')).join('\n')
export function build(){
  const hash=s=>"'sha256-"+createHash('sha256').update(s).digest('base64')+"'"
  const scripts=groups.map(g=>g.map(f=>read('engine/'+f+'.js')).join(''))
  const app=read('ui/i18n.js').replace('{{nl}}',()=>JSON.stringify(JSON.parse(read('ui/nl.json'))))+['app','runner','status-view','start'].map(f=>read('ui/'+f+'.js')).join(''),style=read('ui/style.css')
  for(const s of [...scripts,app])if(/<\/script/i.test(s))throw Error('Script source closes its own element')
  const parts={version:fs.readFileSync(new URL('./VERSION',import.meta.url),'utf8').trim(),style,app,styleHash:hash(style),scriptHashes:[...scripts,app].map(hash).join(' '),
    engine:scripts.map(s=>'<script data-engine>'+s+'</script>').join('\n  ')}
  return read('ui/template.html').replace(/\{\{(\w+)\}\}/g,(_,k)=>{if(!(k in parts))throw Error('Unknown slot '+k);return parts[k]})
}
if(process.argv[1]&&import.meta.url.endsWith(process.argv[1].replaceAll('\\','/').split('/').at(-1))){
  const html=build(),i=process.argv.indexOf('--check')
  if(i>0){
    const same=fs.readFileSync(process.argv[i+1],'utf8').replace(/\r\n/g,'\n')===html
    console.log(same?'Identical bundle':'Bundle differs');if(!same)process.exitCode=1
  }else{
    fs.writeFileSync(new URL('./Log-Masker.html',import.meta.url),html)
    console.log('Wrote Log-Masker.html',html.length)
  }
}
