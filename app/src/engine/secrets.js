
// Credentials that carry no reliable field name: vendor token formats, private
// key blocks and passwords on command lines. Emits exact source offsets.
const SecretRules=(()=>{
 const tokens=[
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])/g,
  /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,255}/g,
  /(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,255}/g,
  /(?<![A-Za-z0-9])gl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_-]{16,255}/g,
  /(?<![A-Za-z0-9])xox[abeoprs]-[A-Za-z0-9-]{10,255}/g,
  /(?<![A-Za-z0-9])xapp-[A-Za-z0-9-]{10,255}/g,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){0,3}/g,
  /(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{16,255}/g,
  /(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,255}/g,
  /(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{35}/g,
  /(?<![A-Za-z0-9])ya29\.[A-Za-z0-9_-]{8,}/g,
  /(?<![A-Za-z0-9])npm_[A-Za-z0-9]{30,}/g,
  /(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}/g,
  /(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g
 ];
 // The last capture is the credential.
 const value='("[^"\\r\\n]+"|\'[^\'\\r\\n]+\'|[^\\s"\'|;&]+)';
 const make=(s,f='gi')=>new RegExp(s,f);
 const captured=[
  /\bhooks\.slack\.com\/services\/([A-Za-z0-9/_-]{12,})/gi,
  /[?&;](?:sig|signature|x-amz-signature|x-amz-security-token|code|client_secret|id_token|access_token|refresh_token|token|api_?key|password|pwd)=([^\s&;#"'<>]+)/gi,
  // "wachtwoord Zomer54! is", "the key for x is Zomer54!": letters, digits and a sign, or
  // a long random string.
  /\b(?:wachtwoord|password|passphrase|passcode|pincode|sleutel|key|token|secret)(?: (?:for|voor|van|of|to) [\w.@-]{2,64})?(?: (?:is|was|wordt|werd|to|naar))? ["'`]?((?=[^\s"'`]*\d)(?=[^\s"'`]*[A-Za-z])(?:(?=[^\s"'`]*[!@#$%^&*?+=])[^\s"'`,;]{8,64}|(?=[^\s"'`]*[a-z])(?=[^\s"'`]*[A-Z])[A-Za-z\d]{20,64}))(?=["'`,;.]?(?:\s|$))/g,
  // "a key in the channel: ..." followed by a long random string.
  /\b(?:wachtwoord|password|passphrase|sleutel|key|token|secret)\b[^:=\r\n"']{0,32}: ((?=[A-Za-z\d]*\d)(?=[A-Za-z\d]*[a-z])(?=[A-Za-z\d]*[A-Z])[A-Za-z\d]{20,64})(?![\w-])/g,
  // DB_PASS=..., SMTP_PASS=...
  /\b[A-Z][A-Z\d_]*_(?:PASS|PASSWD|PWD)=([^\s"'`;&|]{4,})/g,
  // SQL: CREATE USER x IDENTIFIED BY 'y', ALTER ROLE x WITH PASSWORD 'y'.
  /\b(?:PASSWORD|IDENTIFIED BY)\s+'([^'\r\n]{3,})(?=')/gi,
  /\b(?:AccountKey|SharedAccessKey|SharedAccessSignature)=([^\s;"']+)/gi,
  /\b(?:JSESSIONID|PHPSESSID|ASP\.NET_SessionId|connect\.sid|sessionid_token|ESTSAUTH\w*)=([^\s;,"']+)/gi,
  // Compound names such as aws_secret_access_key. Policy and expiry fields stay readable.
  /(?<![\w.-])(?![\w.-]*(?:type|count|length|expir\w*|policy|status|enabled|required|changed|last\w*|age|date|time|elevation\w*|[_.-]?id|name|url|uri|endpoint)["']?[ \t]*[:=])(?:[\w.-]*[_.-])?(?:secret|password|passwd|passphrase|wachtwoord|token|credential|private_?key|secret_?(?:access_?)?key|access_?key|api_?key)(?:[_.-]\w+)?["']?[ \t]*[:=][ \t]*("[^"\r\n]+"|'[^'\r\n]+'|[^\s,;"'}&]+)/gi,
  // mysql -pVALUE is attached. A detached -p prompts and is followed by a database name.
  make('\\b(?:mysql|mysqldump|mysqladmin|mariadb)(?:\\.exe)?\\b[^\\r\\n\\u2028|;&]*?\\s-p'+value,'g'),
  make('\\b(?:sshpass|psexec(?:64)?|plink|pscp|winexe|wmiexec|rclone)(?:\\.exe)?\\b[^\\r\\n\\u2028|;&]*?\\s-(?:p|pw)\\s+'+value),
  make('(?<!\\S)--?(?:password|passwd|passphrase|pass|token|secret|api-?key)(?:\\s+|=)(?!-)'+value),
  make('(?<!\\S)/(?:pass(?:word)?|rp):'+value),
  make('\\bschtasks\\b[^\\r\\n\\u2028]*?\\s/rp\\s+'+value),
  make('\\b(?:curl|wget)(?:\\.exe)?\\b[^\\r\\n\\u2028|;&]*?\\s(?:-u|--user)\\s+[^\\s:"\']+:'+value),
  // Script variables and sentences in tickets. Prose needs a letter, a digit and six characters.
  /\$(?:p|pw|pwd|pass\w*|secret|token|cred\w*|wachtwoord)\s*=\s*("[^"\r\n$]+"|'[^'\r\n]+')/gi,
  /\b(?:password|passphrase|wachtwoord|pincode)\b[^.:=\r\n\u2028]{0,40}?\b(?:is|was|to|naar)\s+((?=[^\s"']*\d)(?=[^\s"']*[a-z])[^\s"',;]{6,})(?<![.])/gi,
  // "Login for the portal: name / Secret123!"
  /\b(?:login|inlog\w*|credentials?|toegang\w*|access|account|portal|beheer\w*|ssh|rdp|vpn)\b[^\r\n\u2028:]{0,40}:[ \t]*[^\s/]{2,64}[ \t]+[/|][ \t]+((?=\S*[A-Za-z])(?=\S*\d)[^\s"',;]{8,64})/gi,
  make('\\bConvertTo-SecureString\\s+(?:-String\\s+)?(?!-)'+value)
 ];
 const benign=/^(?:null|true|false|none|undefined|\*+|x{3,}|\[REDACTED\]|<[^>]*>|\$[\w({].*|%\w+%|-)$/i;

 function keyBlocks(text,emit){
  for(const head of text.matchAll(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g)){
   const from=head.index+head[0].length;
   const tail=text.slice(from,from+32768).search(/-----END [A-Z0-9 ]*PRIVATE KEY/);
   if(tail>=0){
    // One span per line keeps line counts and line-based JSON intact.
    for(const row of text.slice(from,from+tail).matchAll(/[^\r\n\u2028]+/g))emit(from+row.index,from+row.index+row[0].length);
    continue;
   }
   // Truncated block. Cover every following line that looks like key material.
   let at=from;
   for(const row of text.slice(from,from+32768).matchAll(/[^\r\n\u2028]*(?:\r?\n|$)/g)){
    const v=row[0].trim();
    if(at===from&&!v){at+=row[0].length;continue}
    if(!/^(?:\\[rn]|[A-Za-z0-9+/=])+$/.test(v)&&!/^[\w-]+: /.test(v))break;
    const a=at+row[0].indexOf(v);emit(a,a+v.length);at+=row[0].length;
    if(!row[0])break;
   }
  }
 }
 function netUse(text,emit){
  for(const row of text.matchAll(/\bnet1?(?:\.exe)?\s+(use|user)\s+([^\r\n|&"]+)/gi)){
   const base=row.index+row[0].length-row[2].length,args=[...row[2].matchAll(/\S+/g)].filter(m=>!m[0].startsWith('/'));
   // net use [drive:] \\host\share password / net user name password
   const i=row[1].toLowerCase()==='user'?1:args.findIndex(m=>m[0].startsWith('\\\\'))+1;
   const p=i>0?args[i]:null;
   if(p&&p[0]!=='*')emit(base+p.index,base+p.index+p[0].length);
  }
 }
 function each(text,emit){
  const send=(a,b)=>{
   if(/^["']/.test(text.slice(a,b))){a++;b--}
   if(b>a&&!benign.test(text.slice(a,b)))emit({type:'SECRET',start:a,end:b});
  };
  if(text.includes('PRIVATE KEY'))keyBlocks(text,send);
  for(const re of tokens)for(const m of text.matchAll(re))send(m.index,m.index+m[0].length);
  for(const re of captured)for(const m of text.matchAll(re)){
   const end=m.index+m[0].length;send(end-m[1].length,end);
  }
  netUse(text,send);
 }
 return {each};
})();
