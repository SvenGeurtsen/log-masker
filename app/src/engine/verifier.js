
// Second opinion on the finished output. Deliberately shares no pattern or helper
// with the detectors: it looks for broad shapes, so a gap in one detector does not
// silently become a gap here. Extra warnings are acceptable, silence is not.
const OutputVerifier=(()=>{
 const label=/^\[?(?:[A-Z0-9]+_(?:IP)?\d{3,}|REDACTED)\]?$/;
 function entropy(s){
  const n=new Map();for(const c of s)n.set(c,(n.get(c)||0)+1);
  return [...n.values()].reduce((h,k)=>h-k/s.length*Math.log2(k/s.length),0);
 }
 function scan(text){
  const out=[];
  const add=(level,type,start,end)=>{const v=text.slice(start,end);if(v&&!label.test(v)&&!/^\[?REDACTED/.test(v))out.push({level,type,start,end})};
  const each=(level,type,re)=>{for(const m of text.matchAll(re)){const v=m[1]??m[0],end=m.index+m[0].length;add(level,type,end-v.length,end)}};
  // Key material: any long base64 line close after a private key header.
  for(let at=text.indexOf('PRIVATE KEY');at>=0;at=text.indexOf('PRIVATE KEY',at+11)){
   const body=/[A-Za-z0-9+/=]{16,}/.exec(text.slice(at+11,at+400));
   if(body)add('Blocked','Private key',at+11+body.index,at+11+body.index+body[0].length);
  }
  each('Blocked','Token prefix',/\b(?:A[KS]IA[0-9A-Z]{12,}|gh[a-z]_\w{16,}|github_pat_\w{10,}|glpat-[\w-]{10,}|xox[a-z]-[\w-]{8,}|eyJ[\w-]{6,}\.[\w-]{6,}|AIza[\w-]{20,}|sk[-_][\w-]{16,})/g);
  each('Review','Possible password',/\b(?:pass\w*|pwd|wachtwoord|secret|credential\w*)\b["']?[ \t]*(?:[:=]|is|was)[ \t]*["']?((?![\/~])[^\s"',;\[]{4,})/gi);
  each('Review','Possible command-line password',/\s-(?:p|pw)[ =]?([^\s"'-][^\s"']*[\d!@#$%^&*][^\s"']*)/g);
  each('Review','Obfuscated IP address',/\d{1,3}(?:\[\.\]|\(\.\)|\[dot\]|-|_)\d{1,3}(?:\[\.\]|\(\.\)|\[dot\]|-|_|\.)\d{1,3}(?:\[\.\]|\(\.\)|\[dot\]|-|_|\.)\d{1,3}(?![\d-])/gi);
  each('Review','Obfuscated email address',/(?<![\w.+-])[\w.+-]{1,128}(?:\[@\]|\(at\)|\[at\]|%40)[\w.\[\]-]+/gi);
  each('Review','Possible MAC address',/\b(?:[\da-f]{4}\.){2}[\da-f]{4}\b/gi);
  each('Review','Long number near personal data',/\b(?:bsn|burgerservice\w*|iban|rekening\w*|creditcard|tel(?:efoon)?|mobiel|phone)\b[^\d\r\n]{0,20}(\d[\d .-]{6,}\d)/gi);
  each('Review','Partly masked user folder',/[\\/]Users[\\/]+\[[A-Z]+_\d+\]([ .][^\\/\r\n]+)(?=[\\/])/gi);
  for(const m of text.matchAll(/(?<![\w+/=\[-])[A-Za-z0-9+/_-]{20,200}={0,2}(?![\w+/=-])/g)){
   const v=m[0];
   if(/^(?:0x)?[\da-f-]+$/i.test(v)||!/\d/.test(v)||!/[a-z]/.test(v)||!/[A-Z]/.test(v)||v.split(/[\/_-]/).filter(x=>x.length>2).length>4)continue;
   if(entropy(v)>=3.9)add('Review','Random-looking value',m.index,m.index+v.length);
  }
  return out;
 }
 return {scan};
})();
