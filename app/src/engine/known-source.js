// Was every part of a finished text understood? A line is explained when only labels,
// numbers, times and classified fields are left. Running text and unknown fields are
// never explained, so such a source always goes to a reviewer. This is no warning about
// a place in the text. It says that the check cannot vouch for this kind of log.
const Numbers={
 // A day, a time or a moment in seconds or milliseconds since 1970.
 date:v=>/^(?:19|20)\d\d(?:(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:\d{2,6})?)?$/.test(v)||/^1[5-9]\d{8}(?:\d{3})?$/.test(v)
};
const KnownSource=(()=>{
 // Numbers of a system account or a count: uid=1001, user_count=12.
 const counted=key=>Roles.split(key).some(w=>/^(?:uid|gid|count|aantal|total|totaal)$/.test(w));
 const time=/\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[T ]\d{1,2}:\d\d(?::\d\d)?(?:[.,]\d+)?)?(?:\s?(?:Z|UTC|GMT|CES?T|[+-]\d\d:?\d\d))?|\b\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}\b|\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),?\s|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? {1,2}\d{1,2}(?:,? \d{4})?|\b\d{1,2}:\d\d(?::\d\d)?(?:[.,]\d+)?(?:\s?[AP]M|Z)?/g;
 const label=/\[(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\]/g;
 const literal=/^(?:|true|false|null|none|yes|no|ok|ja|nee|on|off|up|n\/a|-|unknown|onbekend)$/i;
 // Text that cannot be a name: every word belongs to the vocabulary of logs.
 const plain=v=>!Slots.open(v.replace(label,' _ '))&&v.replace(label,' ').split(/[^\p{L}\d]+/u).every(w=>!w||/^\d/.test(w)||w.length<2||Lexicon.certain(w)||Products.certain(w));
 // What may stand between the name of a field and its value.
 const joined=/^s?["'\s:=>[({<]*(?:(?:value|val|content)\s*=\s*["'])?$/i;
 // A label that holds only a part of a name: [HOST_001]-78, j[USER_002].
 const torn=/\[(?:HOST|FIREWALL|USER|PERSON|ORG|CLIENT|EMAIL|DOMAIN)_\d{3,}\][-_]?[\p{L}\d]|(?<!\\|[\p{L}\d])(?:[\p{L}\d]{2,}|(?!\\)[\p{L}\d])\[(?:HOST|FIREWALL|USER|PERSON|ORG|CLIENT|EMAIL|DOMAIN)_\d{3,}\]/u;
 function field(f){
  const v=f.value.replace(label,'').trim();
  // A general name inside an object is judged by the name of the object.
  const name=f.owner||f.key,role=Roles.about(name);
  // A number can stand for a person. It only explains itself in a field for facts, or when it
  // is too short, or a date.
  if(/^\d{3,12}$/.test(v)&&!Numbers.date(v)){if(role?.type==='USER')return counted(name)&&(v.length<5||v.length>8);if(v.length>4&&(role?.type||role?.either||!role&&!Roles.measure(name)))return false}
  // An address explains itself. The check warns when its category should have masked it.
  if(!/\p{L}/u.test(v)||literal.test(v)||v.includes(':')&&LogMasker.parseIP(v.replace(/%[\w.-]+$|\/\d{1,3}$/,'')))return true;
  if(role&&!role.technical)return false;
  // A text with a field of its own, such as "host: port-3", is judged by that field.
  if(/[\p{L}_]["']?\s*[:=]\s*\S/u.test(v)&&!/^\w+:\/\//.test(v))return false;
  if(plain(v))return !!role;
  // The name of a rule or a job is only explained in a field for rules and jobs.
  return !!role&&/^[\w.:+-]+$/.test(v)&&(Roles.port(v)||Products.known(v)||Roles.fixed(v)&&Roles.kindOfThing(f.key));
 }
 // The first line that is not explained, or 0.
 function firstUnknown(text,depth=0){
  const done=[],open=[];
  const put=(a,b)=>{if(b>a)done.push([a,b])};
  // The name of a field belongs to the value right behind it: key="x", <key>x, "key":["x".
  // A name further away belongs to another value, and what lies between is not explained.
  const accept=f=>{
   if(!field(f)){if(/^\s*\d+\s*$/.test(f.value))open.push(f.start);return}
   const start=f.start,before=text.slice(Math.max(0,start-80),start),name=f.inner||f.key,key=before.toLowerCase().lastIndexOf(name.toLowerCase());
   put(key>=0&&joined.test(before.slice(key+name.length))?start-before.length+key:start,start+f.value.length);
  };
  Fields.each(text,accept);
  // A cell only explains itself. The name of a column is judged on its own.
  Fields.table(text,f=>{if(field(f))put(f.start,f.start+f.value.length);else if(/^\d+$/.test(f.value))open.push(f.start)},c=>{if(Roles.field(c.key)||plain(c.key))put(c.start,c.start+c.key.length)});
  const inner=depth<5&&LogFormats.unpack(text);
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
   rest=(rest+text.slice(at,to)).replace(label,' ').replace(time,' ').replace(/<\/?[A-Za-z][\w:.-]*(?:\s+(?:[Nn]ame|[Kk]ey|[Ff]ield|[Ii][Dd])(?=\s*=))?|\\[nrt"]/g,' ');
   if(open.some(p=>p>=from&&p<to)||Slots.open(rest))return number;
   if((rest.match(/[\p{L}][\p{L}\d_.-]*/gu)||[]).some(w=>w.length>1&&!literal.test(w))||torn.test(row[0]))return number;
  }
  return 0;
 }
 return {firstUnknown,counted};
})();
