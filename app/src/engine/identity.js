
'use strict';
// Additional deterministic matches. An address always passes through the
// existing IP policy, including when its text uses a different representation.
const IdentityRules = (() => {
  const ip = typeof module !== 'undefined' ? require('./ip.js') : AddressPolicy;
  const dotted = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/g;
  const ipKey = /\b(?:(?:src|dst|source|destination|client|server|remote|local|peer)(?:[_.-]?(?:ip|addr|address))?|ip(?:[_.-]?address)?|ipv4)["']?\s*[:=]\s*["']?$/i;
  const technical = /\b(?:event_?id|pid|ppid|timestamp|time|sessionid|port|hash|flags|size|bytes|threatid|processid|logid)["']?\s*[:=]\s*["']?$/i;
  function collect(text, known) {
    for (const [s] of text.matchAll(dotted)) {
      const addr = ip.parse(s);
      if (addr) known.add(addr.hex);
    }
  }
  function expanded(text, known, emit) {
    const form = /(?<![\w.])(?:0x[\da-f]{8}|\d{3,10})(?![\w.]|%)/gi;
    for (const m of text.matchAll(form)) {
      const raw=m[0], n=Number(raw);
      if (n>4294967295 || n<256) continue;
      const before=text.slice(Math.max(0,m.index-72),m.index);
      const hex=n.toString(16).padStart(8,'0');
      if (technical.test(before) || !(ipKey.test(before) || known.has(hex))) continue;
      const addr=ip.parse([24,16,8,0].map(k=>(n>>>k)&255).join('.'));
      emit({...addr,start:m.index,end:m.index+raw.length,encoding:raw.startsWith('0x')?'hex':'integer'});
    }
    const enc=/(?<![\w%])(?:(?:%[\da-f]{2}|\d|\.){7,45})(?![\w%])/gi;
    for (const m of text.matchAll(enc)) {
      if (!m[0].includes('%')) continue;
      try {
        const a=ip.parse(decodeURIComponent(m[0]));
        if (a) emit({...a,start:m.index,end:m.index+m[0].length,encoding:'percent'});
      } catch {}
    }
    // Only decode bounded tokens. Do not treat arbitrary opaque blobs as text.
    for (const m of text.matchAll(/(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{10,64}={0,2}(?![A-Za-z0-9+/_-])/g)) {
      if (!/^[MNO]/.test(m[0])) continue;
      try {
        const value=atob(m[0]);
        if (!/^[\d.]+$/.test(value) || btoa(value).replace(/=+$/,'')!==m[0].replace(/=+$/,'')) continue;
        const a=ip.parse(value);
        if (a) emit({...a,start:m.index,end:m.index+m[0].length,encoding:'base64'});
      } catch {}
    }
  }
  const specs=[
    ['SID',/\bS-1-\d{1,15}(?:-\d{1,10}){1,15}(?![\w-])/gi],
    ['GUID',/\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b/gi],
    ['CUSTOMER',/(?<!\[)\b(?:CUST(?:OMER)?|KLANT)[-_]\d{3,18}\b/gi],
    ['CUSTOMER',/\b(?:customer|klant|client)[_.-]?(?:id|ref|nummer|number)["']?\s*[:=]\s*["']?([\w.-]+)/gi],
    // Windows profile folders can contain spaces when another path part follows.
    ['USER',/\b[a-z]:\\+Users\\+([^\\/"'\r\n,;:*?<>|]{1,64}(?=\\)|[^\\/"'\s,;]+)/gi],
    ['USER',/\/(?:home|Users|profiles|profielen|userdata|homedirs)\/([^\\/"'\s,;]+)/gi],
    // A share with a folder per account.
    ['USER',/\\(?:profiles|home|homes|users|userdata|redirected|roaming)\$?\\+([^\\/"'\s,;|]+)(?=\\)/gi],
    ['HOST',/(?:^|[\s"'=;,|(>])\\{2,4}([\w.-]+)(?=\\)/g],
    ['SECRET',/\b(?:refresh_token|client_secret|id_token|passwd|pwd|session_token|x-auth-token)["']?\s*[:=]\s*("(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[^\s,;"}']+)/gi],
    ['SECRET',/\b[a-z][a-z0-9+.-]{1,14}:\/\/((?:[^\s/@"]|"(?!\s*[,:}\]]))+@)/gi]
  ];
  // Values that identify nobody: JSON literals and built-in Windows principals.
  const builtinSid=/^S-1-(?:0-0|1-0|2-[01]|3-[0-4]|5-(?:[1-9]|1\d|20|32-\d{3})|16-\d+)$/i;
  const benign=v=>/^(?:null|true|false|undefined|[-.*]+|0\.0\.0\.0|::|255\.255\.255\.255)$/i.test(v)||builtinSid.test(v);
  // Built-in account names exist on every system and explain an event.
  const genericUser=v=>/^(?:root|system|administrator|guest|nobody|daemon|www-data|local service|network service|anonymous(?: logon)?)$/i.test(v);
  function scan(text, known, emit) {
    if (!known) {known=new Set();collect(text,known);}
    expanded(text,known,emit);
    for(const [type, re] of specs) for(const m of text.matchAll(re)) {
      let raw=m[1]||m[0],end=m.index+m[0].length,start=end-raw.length;
      if (/^["']/.test(raw)) {start++;end--;}
      if (raw.endsWith('@') && type==='SECRET') end--;
      if (type==='SECRET' && /^PWD\b/.test(m[0]) && /^[/~]/.test(raw)) continue; // working directory
      // ssh://mbos@maple holds an account. In a web address it can be a token.
      if (type==='SECRET' && raw.endsWith('@') && !raw.includes(':') && /^(?:ssh|sftp|ftp|scp|rsync|rdp|telnet|smb|git\+ssh|svn\+ssh|ldaps?|sip)/i.test(m[0])) {emit({type:'USER',start,end});continue;}
      if(end>start && !benign(text.slice(start,end))) emit({type,start,end});
    }
  }
  // PAN-OS writes the private ranges as "10.0.0.0-10.255.255.255" in a location column.
  const range=/(?:10\.0\.0\.0-10\.255\.255\.255|172\.16\.0\.0-172\.31\.255\.255|192\.168\.0\.0-192\.168\.255\.255)/;
  const inRange=(text,start,end)=>range.test(text.slice(Math.max(0,start-13),end+16))&&(/^-\d/.test(text.slice(end,end+2))||/\d-$/.test(text.slice(Math.max(0,start-2),start)));
  return {scan,collect,benign,genericUser,inRange};
})();
if (typeof module!=='undefined') module.exports=IdentityRules;

