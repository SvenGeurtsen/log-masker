
'use strict';

const LogFormats = (() => {
  const keys = new Map(Object.entries({
    user:'USER', username:'USER', account:'USER', actor:'USER', user_name:'USER',
    host:'HOST', hostname:'HOST', computer:'HOST', device:'HOST', domain:'DOMAIN',
    dns:'DOMAIN', fqdn:'DOMAIN', org:'ORG', organization:'ORG', company:'ORG',
    person:'PERSON', full_name:'PERSON', email:'EMAIL', password:'SECRET',
    token:'SECRET', api_key:'SECRET', secret:'SECRET', access_token:'SECRET'
  }));

  // Single-record-per-line CSV, with doubled quotes and embedded commas.
  function cells(line) {
    const result = [];
    let at = 0;
    while (at <= line.length) {
      const quoted = line[at] === '"';
      if (quoted) at++;
      const start = at;
      while (at < line.length) {
        if (quoted && line[at] === '"') {
          if (line[at+1] !== '"') break;
          at += 2;
        } else if (!quoted && line[at] === ',') break;
        else at++;
      }
      result.push({start, end:at, value:line.slice(start, at)});
      if (quoted && line[at++] !== '"') return [];
      if (at < line.length && line[at] !== ',') return [];
      at++;
    }
    return result;
  }

  function csv(source, record) {
    let header;
    for (const match of source.matchAll(/[^\r\n]+/g)) {
      const line = match[0];
      if (!line.includes(',')) { header = null; continue; }
      const row = cells(line);
      const names = row.map(c => c.value.trim().toLowerCase().replace(/^host name$/,'hostname').replace(/^user name$/,'username'));
      if (names.some(k => keys.has(k)) && names.every(k => /^[a-z_][\w. -]*$/.test(k)) &&
          (!header || names.every((k,i) => k === header[i]))) {
        header = names;
        continue;
      }
      if (!header || header.length !== row.length) continue;
      row.forEach(({start,end,value}, i) => {
        const type = keys.get(header[i]);
        if (type && value) record(type,match.index + start, match.index + end);
      });
    }
  }

  function json(text) {
    if (!/^\s*[{[]/.test(text)) return false;
    try { JSON.parse(text); return true; } catch { return false; }
  }

  function validate(source, output) {
    if (!/^\s*[{[]/m.test(source)) return;
    if (json(source)) {
      if (json(output)) return;
    } else {
      const lines = output.split('\n');
      const bad=source.split('\n').findIndex((s,i) => json(s) && !json(lines[i] || ''));
      if (bad<0) return;
      throw RangeError('Masking would break the JSON on line '+(bad+1)+'. Check custom terms that match JSON syntax.');
    }
    throw RangeError('Masking would break the JSON syntax of this file. Check custom terms that match JSON syntax.');
  }

  // Does this line hold JSON whose escapes are all valid? Text that only resembles JSON,
  // like a raw Windows path in quotes, is left alone.
  const jsonLine=line=>/(?:^|[{\[,])\s*"[^"\\]{0,80}"\s*:/.test(line)&&!/\\/.test(line.replace(/\\(?:["\\/bfnrt]|u[\da-f]{4})/gi,''));

  // Text of the same length in which line breaks and tabs inside JSON strings are blanks.
  // Otherwise "\nPassword: x" reads as the word nPassword and the rules see no field.
  // U+2028 ends a line for a pattern but does not add a line to the document.
  function flat(source) {
    if (!/\\[nrtbf]/.test(source)) return source;
    const whole=json(source),parts=[];let last=0;
    const blank=(at,size,line)=>{parts.push(source.slice(last,at),' '.repeat(size-1)+(line?'\u2028':' '));last=at+size};
    const read=(from,to)=>{
      let string=false,nested=false;
      for (let i=from;i<to;) {
        const c=source.charCodeAt(i);
        if (c===34) {
          string=!string;i++;
          // A JSON document inside a string has escapes of its own.
          nested=string&&/^\s*[{[]\s*(?:\\"|[{[])/.test(source.slice(i,i+16));
        } else if (c!==92||!string) i++;
        else if (nested&&source[i+1]==='\\') {
          if (source[i+2]==='\\'&&source[i+3]==='\\') i+=4;
          else if ('nrtbf'.includes(source[i+2]||' ')) { blank(i,3,source[i+2]==='n');i+=3; }
          else i+=2;
        } else {
          if ('nrtbf'.includes(source[i+1]||' ')) blank(i,2,source[i+1]==='n');
          i+=2;
        }
      }
    };
    if (whole) read(0,source.length);
    else for (let from=0;from<source.length;) {
      let to=source.indexOf('\n',from);if (to<0) to=source.length;
      const line=source.slice(from,to);
      if (line.includes('\\')&&jsonLine(line)) read(from,to);
      from=to+1;
    }
    return last?parts.join('')+source.slice(last):source;
  }

  // The JSON strings that hold line breaks, tabs, quotes or other escapes, decoded and
  // placed below each other. A message inside JSON then reads like the original log, also
  // when it is a JSON document itself. at[i] is the place of character i in the source and
  // at[i+1] the end of it. Returns null when there is nothing to decode.
  function unpack(source) {
    if (!/\\[nrt"u]/.test(source)) return null;
    const ranges=[];let total=0;
    const read=(from,to)=>{
      let start=-1,escaped=false;
      for (let i=from;i<to;i++) {
        const c=source.charCodeAt(i);
        if (c===92&&start>=0) { if ('nrt"u'.includes(source[i+1]||' ')) escaped=true;i++; }
        else if (c===34) {
          if (start<0) { start=i+1;escaped=false; }
          else { if (escaped) { ranges.push([start,i]);total+=i-start+1; } start=-1; }
        }
      }
    };
    if (json(source)) read(0,source.length);
    else for (let from=0;from<source.length;) {
      let to=source.indexOf('\n',from);if (to<0) to=source.length;
      const line=source.slice(from,to);
      if (line.includes('\\')&&jsonLine(line)) read(from,to);
      from=to+1;
    }
    if (!ranges.length) return null;
    const at=new Int32Array(total+1),parts=[],plain={n:'\n',r:'\r',t:'\t',b:' ',f:' '};let k=0;
    for (const [from,to] of ranges) {
      for (let i=from;i<to;) {
        let next=source.indexOf('\\',i);if (next<0||next>to) next=to;
        if (next>i) { parts.push(source.slice(i,next));while(i<next)at[k++]=i++; }
        if (i>=to) break;
        const c=source[i+1];at[k++]=i;
        if (c==='u') { parts.push(String.fromCharCode(parseInt(source.slice(i+2,i+6),16)||32));i+=6; }
        else { parts.push(plain[c]||c);i+=2; }
      }
      // The line end between two strings stands for the closing quote.
      at[k++]=to;parts.push('\n');
    }
    at[k]=source.length;
    return {text:parts.join(''),at};
  }

  // Escapes in JSON strings, such as \" and \u00e9. A mask may not start or end inside one.
  function escapes(source) {
    let whole=null,from=0,to=-1,strict=false;
    const inside=at=>{
      if (whole??=json(source)) return true;
      if (at<from||at>=to) {
        from=source.lastIndexOf('\n',at-1)+1;to=source.indexOf('\n',at);if (to<0) to=source.length;
        strict=jsonLine(source.slice(from,to));
      }
      return strict;
    };
    const odd=at=>{let n=0;while(source[at-n]==='\\')n++;return n%2===1};
    // The escape around a position, or null when the position is a normal border.
    const around=at=>{
      if (source[at-1]==='\\'&&odd(at-1)&&inside(at-1)) return {start:at-1,end:at+(source[at]==='u'?5:1),letter:source[at]==='u'};
      for (let k=2;k<=5;k++) if (source[at-k+1]==='u'&&source[at-k]==='\\') return odd(at-k)&&inside(at-k)?{start:at-k,end:at-k+6,letter:true}:null;
      return null;
    };
    // The closing quote of the string around a value, or -1.
    const quote=(from,to)=>{
      for (let q=from;q<to;q++) if (source.charCodeAt(q)===34&&!odd(q-1)) return inside(q)?q:-1;
      return -1;
    };
    return {around,quote,fit(span){
      const a=around(span.start),b=around(span.end);
      if (a) span.start=a.letter?a.start:a.end;
      if (b) span.end=b.letter?b.end:b.start;
      return span.start<span.end;
    }};
  }

  return {csv,validate,escapes,flat,unpack};
})();
if (typeof module !== 'undefined') module.exports = LogFormats;

