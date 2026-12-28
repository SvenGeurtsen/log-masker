
// Personal data with a checkable format. Check digits keep log counters visible.
const PersonalRules=(()=>{
 const digits=s=>s.replace(/\D/g,'');
 function bsn(s){
  const d=digits(s);
  return d.length===9&&!/^(\d)\1+$/.test(d)&&[...d].reduce((n,c,i)=>n+Number(c)*(i===8?-1:9-i),0)%11===0;
 }
 // Registered lengths. Device serials can pass mod-97 by chance.
 const ibanLength={NL:18,BE:16,DE:22,FR:27,GB:22,IE:22,LU:20,ES:24,PT:25,IT:27,AT:20,CH:21,LI:21,DK:18,SE:24,NO:15,FI:18,IS:26,PL:28,CZ:24,SK:24,HU:28,RO:24,BG:22,HR:21,SI:19,EE:20,LV:21,LT:20,GR:27,CY:28,MT:31,MC:27,SM:27,TR:26,UA:29,RS:22,BA:20,ME:22,MK:19,AL:28,MD:24,GE:22,IL:23,SA:24,AE:23,QA:29,KW:30,BH:22};
 function iban(s){
  const v=s.replace(/[ -]/g,'').toUpperCase();
  if(!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(v))return false;
  if(ibanLength[v.slice(0,2)]!==v.length)return false;
  let r=0;
  for(const c of v.slice(4)+v.slice(0,4))for(const d of String(parseInt(c,36)))r=(r*10+Number(d))%97;
  return r===1;
 }
 function luhn(s){
  const d=digits(s);
  return [...d].reverse().reduce((n,c,i)=>{let v=Number(c);if(i%2){v*=2;if(v>9)v-=9}return n+v},0)%10===0;
 }
 const technical=/(?:id|port|seq|size|bytes?|sess\w*|time\w*|count|serial\w*|number|policy|event\w*)["']?\s*[:=]\s*["']?$/i;
 const date='(?:\\d{1,2}[-/.]\\d{1,2}[-/.]\\d{4}|\\d{4}[-/.]\\d{1,2}[-/.]\\d{1,2}|\\d{1,2} (?:jan|feb|maart|mar|apr|mei|may|jun|jul|aug|sep|okt|oct|nov|dec)[a-z]* \\d{4})';
 function each(text,emit){
  const send=(type,start,value)=>emit({type,start,end:start+value.length});
  for(const m of text.matchAll(/\b(?:bsn|burgerservicenummer|sofi-?nummer)\b[^\d\r\n\u2028]{0,24}(\d{4}\.?\d{2}\.?\d{3}|\d{3}[ .]\d{3}[ .]\d{3})(?!\d)/gi))
   if(bsn(m[1]))send('BSN',m.index+m[0].length-m[1].length,m[1]);
  // Try the longest grouping first because words after an IBAN can look like groups.
  for(const m of text.matchAll(/(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,3})?(?![A-Za-z0-9])/gi)){
   let v=m[0];
   while(v.length>=15&&!iban(v)){const cut=Math.max(v.lastIndexOf(' '),v.lastIndexOf('-'));if(cut<0){v='';break}v=v.slice(0,cut)}
   if(v.length>=15)send('IBAN',m.index,v);
  }
  for(const m of text.matchAll(/(?<![\w.+-])(?:3[47]\d{2}[ -]?\d{6}[ -]?\d{5}|(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){3})(?![\w-]|\.\d)/g))
   if(luhn(m[0])&&!technical.test(text.slice(Math.max(0,m.index-32),m.index)))send('CARD',m.index,m[0]);
  for(const re of [
   /(?<![\w+.])(?:\+|00)31[ -]?(?:\(0\)[ -]?)?[1-9](?:[ -]?\d){8}(?!\d)/g,
   /(?<![\w+.-])06[ -]?[1-9](?:[ -]?\d){7}(?![\w-]|\.\d)/g,
   /(?<![\w+.-])0[1-9]\d{1,2}-\d{6,7}(?![\w-]|\.\d)/g,
   /(?<![\w+.])\+[1-9]\d{0,2}[ .-](?:\(\d{1,4}\)[ .-]?)?\d(?:[ .-]?\d){6,11}(?![\w-])/g
  ])for(const m of text.matchAll(re)){
   const n=digits(m[0]).length;
   if(n<10||technical.test(text.slice(Math.max(0,m.index-32),m.index)))continue;
   send('PHONE',m.index,m[0]);
  }
  const street=/(?<![\p{L}\d])\p{Lu}[\p{L}'-]*(?: \p{L}[\p{L}'-]*){0,3}?(?:straat|laan|weg|plein|gracht|kade|singel|dijk|dreef|steeg|hof|pad) \d{1,5}(?: ?[a-zA-Z](?![\p{L}\d]))?(?:-\d{1,4})?(?![\d.:])/gu;
  for(const m of text.matchAll(street))send('ADDRESS',m.index,m[0]);
  // A postcode needs a place name or an explicit field. "4096 KB" must stay visible.
  for(const m of text.matchAll(/(?<![\w.-])[1-9]\d{3} ?(?!SA|SD|SS|KB|MB|GB|TB|MS)[A-Z]{2}(?=,? \p{Lu}\p{Ll})/gu))send('ADDRESS',m.index,m[0]);
  // The place that follows a postcode completes the address.
  for(const m of text.matchAll(/(?<![\w.-])[1-9]\d{3} ?(?!SA|SD|SS|KB|MB|GB|TB|MS)[A-Z]{2},? {1,2}(\p{Lu}[\p{L}'-]+(?:[ -](?:aan|den|de|op|bij|en)[ -](?:de |den |het )?\p{Lu}?[\p{L}'-]+|[ -]\p{Lu}[\p{L}'-]+)?)/gu))send('LOCATION',m.index+m[0].length-m[1].length,m[1]);
  for(const m of text.matchAll(/\b(?:postcode|postal_?code|zip_?code)["']?\s*[:=]?\s*["']?([1-9]\d{3} ?[A-Z]{2})\b/gi))send('ADDRESS',m.index+m[0].length-m[1].length,m[1]);
  for(const m of text.matchAll(new RegExp('\\b(?:geboren|geboortedatum|geb\\.|born|dob|date of birth|birth_?date)[\\s"\':=]{0,6}(?:op |on )?('+date+')(?!\\d)','gi')))
   send('DATE',m.index+m[0].length-m[1].length,m[1]);
 }
 return {each,bsn,iban,luhn};
})();
