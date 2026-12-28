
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
 return {of,project};
})();
