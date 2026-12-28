// Was every part of a finished text understood? A line is explained when only labels,
// numbers, times and classified fields are left. Running text and unknown fields are
// never explained, so such a source always goes to a reviewer. This is no warning about
// a place in the text. It says that the check cannot vouch for this kind of log.
const KnownSource=(()=>{
 const time=/\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[T ]\d{1,2}:\d\d(?::\d\d)?(?:[.,]\d+)?)?(?:\s?(?:Z|UTC|GMT|CES?T|[+-]\d\d:?\d\d))?|\b\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}\b|\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),?\s|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? {1,2}\d{1,2}(?:,? \d{4})?|\b\d{1,2}:\d\d(?::\d\d)?(?:[.,]\d+)?(?:\s?[AP]M|Z)?/g;
 const label=/\[(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\]/g;
 const literal=/^(?:|true|false|null|none|yes|no|ja|nee|on|off|n\/a|-|unknown|onbekend)$/i;
 // Text that cannot be a name: every word belongs to the vocabulary of logs.
 const plain=v=>v.replace(label,' ').split(/[^\p{L}\d]+/u).every(w=>!w||/^\d/.test(w)||w.length<2||Lexicon.certain(w)||Products.certain(w));
 function field(f){
  const v=f.value.replace(label,'').trim();
  if(!/\p{L}/u.test(v)||literal.test(v))return true;
  const role=Roles.field(f.key);
  if(role&&!role.technical)return false;
  if(plain(v))return !!role;
  // The name of a rule or a job is only explained in a field for rules and jobs.
  return !!role&&/^[\w.:+-]+$/.test(v)&&(Roles.port(v)||Products.known(v)||Roles.object(v)&&Roles.kindOfThing(f.key));
 }
 // The first line that is not explained, or 0.
 function firstUnknown(text,depth=0){
  const done=[];
  const put=(a,b)=>{if(b>a)done.push([a,b])};
  const accept=f=>{
   const start=f.start,end=start+f.value.length;
   if(field(f)){
    // The key in front belongs to the field.
    const before=text.slice(Math.max(0,start-80),start),key=before.lastIndexOf(f.key);
    put(key<0?start:start-before.length+key,end);
   }
  };
  Fields.each(text,accept);
  // A header explains itself when every column is classified.
  const columns=new Set();
  Fields.table(text,f=>{columns.add(f.key);accept({...f,key:f.key})});
  const head=new Set([...columns].flatMap(c=>c.match(/[\p{L}][\p{L}\d_.-]*/gu)||[]));
  const inner=depth<3&&LogFormats.unpack(text);
  if(inner&&!firstUnknown(inner.text,depth+1))for(const [a,b] of inner.ranges)put(a,b);
  // A field that holds nothing but a label.
  for(const m of text.matchAll(/[A-Za-z][\w.-]{0,60}["']?\s*[:=]\s*["'(<]?(?=\[(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\])/g))put(m.index,m.index+m[0].length);
  // Keys of numbers, literals, lists and objects in JSON.
  for(const m of text.matchAll(/"[^"\\\r\n]{1,64}"\s*:\s*(?=[[{\d-]|true\b|false\b|null\b)/g))put(m.index,m.index+m[0].length);
  done.sort((a,b)=>a[0]-b[0]);
  let k=0,number=0;
  for(const row of text.matchAll(/[^\n]*\n?/g)){
   if(!row[0])break;
   number++;
   const from=row.index,to=from+row[0].length;let rest='',at=from;
   while(k<done.length&&done[k][1]<=from)k++;
   for(let i=k;i<done.length&&done[i][0]<to;i++){if(done[i][0]>at)rest+=text.slice(at,done[i][0]);rest+=' ';at=Math.max(at,Math.min(to,done[i][1]))}
   rest=(rest+text.slice(at,to)).replace(label,' ').replace(time,' ').replace(/<\/?[A-Za-z][\w:.-]*|\\[nrt"]/g,' ');
   // The header of a table.
   const words=rest.match(/[\p{L}][\p{L}\d_.-]*/gu)||[];
   if(words.length&&!words.every(w=>w.length<2||literal.test(w)||head.has(w)))return number;
  }
  return 0;
 }
 return {firstUnknown};
})();
