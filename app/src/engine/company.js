// Look for company clues before applying the technical syntax filters.
// Share evidence between files in this project, never across sessions.
const CompanyClues=(()=>{
 const common=new Set(('windows microsoft microsoft.net microsoft office microsoft shared powershell windowspowershell common files windowsapps windows defender windows nt windows kits windows security windows mail internet explorer windows media player windows photo viewer reference assemblies microsoft visual studio windows powershell dotnet nodejs google mozilla mozilla firefox mozilla maintenance service microsoft edge microsoft onedrive microsoft sql server oracle java python git openssh openssl nvidia corporation intel amd dell hp lenovo adobe vmware docker packages package cache programdata desktop public users tools bin run logs data temp update updater drivers system32 syswow64 scripts services application applications software plugins modules sdk company customer client test default setup install uninstaller shared resources security network agent application data palo alto networks cortex traps endpoint protection').split(' '));
 const standard=/^(?:microsoft(?:[ ._-].*)?|windows(?:[ ._-].*)?|common files|internet explorer|reference assemblies|package cache|application data|mozilla firefox|mozilla maintenance service|nvidia corporation|palo alto networks|endpoint protection|python[\d.]*|powershell(?: core)?|7-zip|node\.js|notepad\+\+|[a-z]?\d+(?:\.\d+)*)$/i;
 function compile(docs,aliases){
  const hints=new Map();
  for(const s of docs){
   for(const m of s.matchAll(/(?:\b[a-z]:[\\/]+(?:program files(?: \(x86\))?|programdata)|%(?:programfiles(?:\(x86\))?|programw6432|programdata)%)[\\/]+([^\\/\r\n":*?<>|]{2,80})(?=[\\/])/gi)){
    const v=m[1].trim(),k=v.toLowerCase();
    if(!/\p{L}/u.test(v)||common.has(k)||standard.test(k)||/[[\]{}$%]/.test(v)||aliases?.entries.has(k))continue;
    if(hints.size<4096)hints.set(k,'Installation folder');
   }
   for(const m of s.matchAll(/\b(?:company(?:_name)?|customer_name|organization|organisation|klantnaam|tenant_name)["']?\s*[:=]\s*["']?([\p{L}\d][\p{L}\d-]{1,39})(?=["',;}\s]|$)/giu)){
    const k=m[1].toLowerCase();
    if(!common.has(k)&&!standard.test(k)&&!aliases?.entries.has(k)&&hints.size<4096)hints.set(k,'Company field');
   }
  }
  const dict=new Map(hints);
  for(const [k] of aliases?.entries||[])dict.set(k,'Customer alias');
  return {hints,dict,aliases};
 }
 function each(s,model,emit){
  if(!model||!model.dict.size)return;
  const {hints,dict,aliases}=model;
  const send=(a,end,key,why)=>{
   const client=aliases?.entries.get(key);
   emit({start:a,end,type:client?'CLIENT':'ORG',client:client||key,field:why});
  };
  // Match whole path components, including names with spaces and punctuation.
  for(const m of s.matchAll(/[\\/]+([^\\/\r\n":*?<>|]{2,160})(?=[\\/])/g)){
   const v=m[1].trim(),key=v.toLowerCase();
   if(!hints.has(key))continue;
   const start=m.index+m[0].length-m[1].length+m[1].indexOf(v);
   send(start,start+v.length,key,hints.get(key));
  }
  for(const m of s.matchAll(/[\p{L}\d]+/gu)){
   const v=m[0],k=v.toLowerCase(),a=m.index,b=a+v.length;
   if(s[a-1]==='['||s[b]===' '&&/^\s*[:=]/.test(s.slice(b,b+8))||/^[=:]/.test(s.slice(b,b+1)))continue;
   if(hints.has(k)&&!/[0-9a-f]{24,}/i.test(v)&&!/[._-](?:exe|dll|cmd|ps1)$/i.test(v)){
    if(!/^[a-z]{2}$/i.test(v)||/[\\/]/.test(s[a-1]||''))send(a,b,k,hints.get(k));
   }
  }
  // Restrict partial word matches to filename stems with real case boundaries.
  for(const m of s.matchAll(/[\p{L}\d_-]{2,240}(?=\.(?:ps1|psm1|psd1|cmd|bat|exe|dll|msi|vbs|js|py|sh|conf|config|json|xml|csv|txt|log|zip|pdf|docx?|xlsx?)\b)/giu)){
   const stem=m[0];
   for(const part of stem.matchAll(/[\p{L}\d]+/gu)){
    const w=part[0],a=m.index+part.index;
    const boundaries=[0];
    for(let i=1;i<w.length;i++)if(/[A-Z]/.test(w[i])&&(/[a-z0-9]/.test(w[i-1])||/[a-z]/.test(w[i+1]||'')))boundaries.push(i);
    boundaries.push(w.length);
    for(let j=0;j<boundaries.length-1;j++){
      const left=boundaries[j];
      for(let t=boundaries.length-1;t>j;t--){
       const right=boundaries[t],key=w.slice(left,right).toLowerCase();
       if(key.length<2||!dict.has(key))continue;
       send(a+left,a+right,key,'Company in filename');j=t-1;break;
      }
    }
   }
  }
 }
 return {compile,each};
})();

