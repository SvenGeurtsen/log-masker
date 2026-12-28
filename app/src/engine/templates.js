
// Log lines repeat with other addresses, times and counters. A template replaces
// those parts, so a model reads each distinct sentence once. Predictions move back
// to the exact offsets of every line that shares the template.
const Templates=(()=>{
 const varying=/[0-9a-f]*\d[0-9a-f]{7,}|\d+/gi;
 // fixed: sorted, non-overlapping [start,end] pairs relative to the line.
 function of(line,fixed){
  const slots=[];let key='',at=0;
  const literal=(a,b)=>{
   let from=a;
   for(const m of line.slice(a,b).matchAll(varying)){
    const s=a+m.index;key+=line.slice(from,s)+'\u0002';slots.push([s,s+m[0].length]);from=s+m[0].length;
   }
   key+=line.slice(from,b);
  };
  for(const [a,b] of fixed){literal(at,a);key+='\u0001';slots.push([a,b]);at=b}
  literal(at,line.length);
  return {key,slots};
 }
 function move(pos,from,to,end){
  let l=0,h=from.length;
  while(l<h){const m=(l+h)>>1;if(from[m][0]<=pos)l=m+1;else h=m}
  const i=l-1;
  if(i<0)return pos;
  const [a,b]=from[i];
  if(pos>=b)return to[i][1]+pos-b;
  return pos===a?to[i][0]:end?to[i][1]:to[i][0];
 }
 const project=(hits,from,to)=>from===to?hits:hits.map(h=>({...h,start:move(h.start,from,to,false),end:move(h.end,from,to,true)})).filter(h=>h.end>h.start);
 // Answers are also stored by the text itself, in memory only. A piece whose template
 // changed between planning and processing still finds its answer.
 const mark='\u0003';
 const store=(answers,planned,hits)=>answers.set(planned.key,{slots:planned.slots,hits}).set(mark+planned.line,{hits});
 const literal=(answers,piece,slots)=>{const x=answers?.get(mark+piece);return x?{hits:x.hits,slots}:undefined};
 return {of,project,store,literal};
})();

// A line without the messages inside it. Those are read as separate texts, so the line
// keeps one mark for each. Positions move between the line and the shortened form.
const Shortened=(()=>{
 const stub='\u2026';
 function of(ranges=[]){
  let r=0;
  return {line(text,offset){
   const end=offset+text.length,cuts=[];
   while(r<ranges.length&&ranges[r][1]<=offset)r++;
   // A message may continue on the next lines.
   for(let k=r;k<ranges.length&&ranges[k][0]<end;k++){const a=Math.max(0,ranges[k][0]-offset),b=Math.min(text.length,ranges[k][1]-offset);if(b>a)cuts.push([a,b])}
   if(!cuts.length)return {line:text,back:(a,b)=>[a+offset,b+offset],into:(a,b)=>[a-offset,b-offset]};
   let line='',at=0;const kept=[];
   for(const [a,b] of cuts){if(a>at)kept.push([line.length,at,a-at]);line+=text.slice(at,a)+stub;at=b}
   if(at<text.length){kept.push([line.length,at,text.length-at]);line+=text.slice(at)}
   // The kept part that ends after p, in either form.
   const after=(p,from)=>{let l=0,h=kept.length;while(l<h){const m=(l+h)>>1;if(kept[m][from]+kept[m][2]<=p)l=m+1;else h=m}return kept[l]};
   return {line,
    // Null when a prediction touches a mark.
    back(a,b){const k=after(a,0);return k&&a>=k[0]&&b<=k[0]+k[2]?[offset+k[1]+a-k[0],offset+k[1]+b-k[0]]:null},
    into(a,b){a-=offset;b-=offset;const k=after(a,1);if(!k||k[1]>=b)return null;
     const s=Math.max(a,k[1]);return [k[0]+s-k[1],k[0]+Math.min(b,k[1]+k[2])-k[1]]}};
  }};
 }
 return {of};
})();
