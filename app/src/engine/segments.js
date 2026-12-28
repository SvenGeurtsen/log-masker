
// Models read bounded pieces. A long line is cut between records or words, so the
// pieces of a one-line JSON export look alike and share templates. Every character
// belongs to exactly one piece; the text around a cut is read twice.
const Segments=(()=>{
 const limit=2048,overlap=160;
 function of(line){
  if(line.length<=limit)return [{start:0,end:line.length,from:0,to:line.length}];
  const cuts=[0];
  // Records of an array or concatenated objects.
  for(const m of line.matchAll(/\}\s*,?\s*(?=\{)/g)){const at=m.index+m[0].length;if(at>cuts.at(-1))cuts.push(at)}
  cuts.push(line.length);
  const out=[];
  for(let i=0;i+1<cuts.length;i++){
   let a=cuts[i];const b=cuts[i+1];
   while(b-a>limit){
    // Prefer a separator in the last part of the window. Never cut a surrogate pair.
    let cut=a+limit;const back=line.slice(cut-overlap,cut),m=/^.*[\s,;|&](?=[^\s,;|&]*$)/s.exec(back);
    if(m)cut=cut-overlap+m[0].length;else if(/[\uDC00-\uDFFF]/.test(line[cut]))cut--;
    out.push([a,cut]);a=cut;
   }
   if(b>a)out.push([a,b]);
  }
  const edge=new Set(cuts);
  // start/end: what the model reads. from/to: the part this piece decides about.
  return out.map(([a,b])=>{
   const inner=!edge.has(a);let start=inner?Math.max(0,a-overlap):a,end=edge.has(b)?b:Math.min(line.length,b+overlap);
   if(start&&/[\uDC00-\uDFFF]/.test(line[start]))start--;
   if(end<line.length&&/[\uDC00-\uDFFF]/.test(line[end]))end++;
   return {start,end,from:a,to:b};
  });
 }
 return {of,limit};
})();
