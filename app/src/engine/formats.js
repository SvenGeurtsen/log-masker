'use strict';
// The lines of a text that hold something, as {0: line, index}. A pattern for a whole line can
// fail on one line of more than 16 million characters: after a lot of work V8 no longer
// optimizes new patterns and then keeps a step for every character. wide: U+2028 ends a line too.
const Lines={*all(text,wide=false){
  const signs=wide?['\n','\r','\u2028']:['\n','\r'],next=signs.map(()=>-1);
  for(let from=0;from<text.length;){
    let to=text.length;
    for(let k=0;k<signs.length;k++){
      if(next[k]<from){const at=text.indexOf(signs[k],from);next[k]=at<0?text.length:at}
      if(next[k]<to)to=next[k];
    }
    if(to>from){const line=[text.slice(from,to)];line.index=from;yield line}
    from=to+1;
  }
}};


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
    for (const match of Lines.all(source)) {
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

  // Does a string of this text open a JSON text?
  const holds=s=>/"\s*[{[]\s*(?:\\"|[{[])/.test(s);

  // Reads a table the strict way (RFC 4180, with any of four separators): every row has the
  // same number of cells, a quote only opens a cell at its start, and what follows a closing
  // quote is a separator or the end of the row. visit(row, cell, start, end, quoted) gets
  // the content without its quotes. Text that only resembles a table gives null: a table
  // has a quoted cell or a first row that can only be a header.
  function table(source, visit) {
    const first=/^\uFEFF?[^\r\n]*/.exec(source)[0];
    for (const sep of [',',';','\t','|']) {
      if (!first.includes(sep)) continue;
      const seen={rows:0,cells:0,quoted:false};
      if (walk(source,sep,seen,null)&&seen.rows>1&&seen.cells>1&&(seen.quoted||heading(first,sep))) {
        if (visit) walk(source,sep,{rows:0,cells:0,quoted:false},visit);
        return {sep,rows:seen.rows,cells:seen.cells};
      }
    }
    return null;
  }
  const heading=(line,sep)=>{
    const names=line.replace(/^\uFEFF/,'').split(sep).map(n=>n.trim().replace(/^"|"$/g,''));
    return names.length>1&&new Set(names).size===names.length&&names.every(n=>/^[\p{L}_][\p{L}\d_ ./()#-]{0,47}$/u.test(n))&&(typeof Roles==='undefined'||names.filter(n=>Roles.field(n)).length>=names.length/2);
  };
  // seen.line is the line on which reading stopped.
  function walk(source, sep, seen, visit) {
    const cut=sep.charCodeAt(0),size=source.length;
    let i=source.charCodeAt(0)===0xfeff?1:0;seen.line=1;
    while (i<size) {
      let n=0;
      for (;;) {
        const quoted=source.charCodeAt(i)===34;let a=quoted?i+1:i;
        if (quoted) {
          seen.quoted=true;
          for (i++;;i++) {
            i=source.indexOf('"',i);if (i<0) return false;
            if (source.charCodeAt(i+1)!==34) break;
            i++;
          }
        } else while (i<size) {
          const c=source.charCodeAt(i);
          if (c===cut||c===10||c===13) break;
          if (c===34) return false;
          i++;
        }
        if (visit) visit(seen.rows,n,a,i,quoted);
        n++;if (quoted) i++;
        if (source.charCodeAt(i)!==cut||i>=size) break;
        i++;
      }
      const c=source.charCodeAt(i);
      if (i<size&&c!==10&&c!==13) return false;
      if (seen.cells&&n!==seen.cells) return false;
      // One column is no table, and there is no need to read the rest.
      if (n<2) return false;
      seen.cells=n;seen.rows++;
      if (c===13) i++;
      if (source.charCodeAt(i)===10) i++;
      // An empty line may only close the text.
      if (/^[\r\n]*$/.test(source.slice(i,i+3))&&!source.slice(i).trim()) return true;
    }
    return true;
  }
  // The names of the elements and attributes of an XML text in their order, or null when
  // it is not well formed.
  function xml(source) {
    if (!/^\uFEFF?\s*<[?!A-Za-z]/.test(source)||!/>\s*$/.test(source)) return null;
    const open=[],names=[];let at=0,roots=0;
    for (const m of source.matchAll(/<(?:\?[\s\S]*?\?>|!--[\s\S]*?-->|!\[CDATA\[[\s\S]*?\]\]>|!DOCTYPE[^<>]*>|(\/)?([A-Za-z_][\w:.-]*)((?:\s+[\w:.-]+\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/)?>)/g)) {
      const between=source.slice(at,m.index);at=m.index+m[0].length;
      if (/[<]/.test(between)||!open.length&&between.replace(/^\uFEFF/,'').trim()) return null;
      if (!m[2]) continue;
      if (m[1]) { if (open.pop()!==m[2]) return null;continue; }
      if (!open.length&&roots++) return null;
      names.push(m[2],...[...(m[3]||'').matchAll(/([\w:.-]+)\s*=\s*(?:"[^"]*"|'[^']*')/g)].map(x=>x[1]));
      if (!m[4]) open.push(m[2]);
    }
    return open.length||!roots||source.slice(at).trim()?null:names;
  }

  // Is every structure of a text still the same after masking? JSON, tables and XML, also
  // when one is packed in a value of the other. Gives null when all is well, otherwise
  // {kind, line}. The line counts from the start of the text.
  function damage(a, b, depth=0) {
    if (a===b||depth>8) return null;
    const line=at=>{let n=1;for (let i=a.indexOf('\n');i>=0&&i<at;i=a.indexOf('\n',i+1)) n++;return n};
    if (/^\s*[{[]/.test(a)) {
      if (json(a)) return json(b)?inside(JSON.parse(a),JSON.parse(b),depth)&&{kind:'JSON',line:1}:{kind:'JSON',line:1};
    }
    if (depth?/[\r\n]/.test(a)&&/[,;\t|]/.test(a):/[,;\t|]/.test(a)) {
      const cells=[];let packed=false;
      const shape=table(a,(r,c,s,e,q)=>{cells.push(s,e);packed||=q});
      if (shape) {
        let k=0,bad=0;const text=(t,s,e)=>t.slice(s,e).replaceAll('""','"');
        // The masked text is read with the same separator, whatever its first row says now.
        const other={rows:0,cells:0,quoted:false},read=walk(b,shape.sep,other,(r,c,s,e)=>{
          if (!bad&&k<cells.length&&packed&&e-s>8) { const x=text(a,cells[k],cells[k+1]);if (/^\s*[{[<]|[\r\n]/.test(x)&&damage(x,text(b,s,e),depth+1)) bad=k+1; }
          k+=2;
        });
        if (!read||other.rows!==shape.rows||other.cells!==shape.cells) return {kind:'CSV',line:broken(a,b,cells,shape)};
        return bad?{kind:'CSV',line:line(cells[bad-1])}:null;
      }
    }
    if (/^\uFEFF?\s*</.test(a)) {
      const names=xml(a);
      if (names) { const now=xml(b);return now&&now.join('\n')===names.join('\n')?null:{kind:'XML',line:1}; }
    }
    if (depth) return null;
    // A value can hold a line break, so the lines of the two texts are matched by their JSON.
    const x=a.split('\n'),y=b.split('\n'),lines=y.length===x.length?y:y.filter(json);let k=0;
    const i=x.findIndex((s,i)=>{if (!json(s)) return false;const t=lines===y?y[i]:lines[k++];return !json(t||'')||inside(JSON.parse(s),JSON.parse(t),depth)});
    return i<0?null:{kind:'JSON',line:i+1};
  }
  // Two JSON values: the same members, and texts in them that kept their structure.
  function inside(a, b, depth) {
    if (typeof a==='string') return a.length>4&&(/^\s*[{[<]/.test(a)||/[\r\n]/.test(a))&&(typeof b!=='string'||!!damage(a,b,depth+1));
    if (!a||typeof a!=='object') return false;
    if (!b||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b)) return true;
    const x=Object.keys(a),y=Object.keys(b);
    // Two spellings of one machine as names of fields get the same label, and a reader keeps one
    // of them. The text itself is still valid. The other fields are compared by their name.
    if (x.length!==y.length) return !y.some(k=>/^\[[A-Z\d]+_\d{3,}\]$/.test(k))||x.some(k=>Object.hasOwn(b,k)&&inside(a[k],b[k],depth));
    return x.some((k,i)=>inside(a[k],b[y[i]],depth));
  }
  // The first line of a table on which the finished text no longer reads as the same row.
  function broken(a, b, cells, shape) {
    const seen={rows:0,cells:0,quoted:false};walk(b,shape.sep,seen,null);
    const at=cells[Math.min(seen.rows,shape.rows-1)*shape.cells*2]||0;
    let n=1;for (let i=a.indexOf('\n');i>=0&&i<at;i=a.indexOf('\n',i+1)) n++;return n;
  }

  // Refuses an output that lost a structure of its source. Such a text is never shown,
  // copied or saved. The message names the place, not what stands there.
  function validate(source, output) {
    const bad=damage(source,output);
    if (!bad) return;
    throw RangeError('Masking would break the '+bad.kind+' on line '+bad.line+'. Check custom terms that match '+bad.kind+' syntax.');
  }

  // The characters between the cells of a table: separators, line ends and the quotes around
  // a cell. No mask may cover one. Outside a strict table only quoted cells count.
  function walls(source) {
    const list=[];
    // The elements of an XML text, without the values of their attributes.
    if (/^\uFEFF?\s*</.test(source)&&xml(source)) {
      for (const m of source.matchAll(/<(?:\?[\s\S]*?\?>|!--|!\[CDATA\[|!DOCTYPE[^<>]*>|\/?[A-Za-z_][\w:.-]*(?:\s+[\w:.-]+\s*=\s*(?:"[^"<]*"|'[^'<]*'))*\s*\/?>)|-->|\]\]>/g)) {
        let at=m.index;
        for (const v of m[0].matchAll(/=\s*(?:"([^"<]*)"|'([^'<]*)')/g)) { const n=(v[1]??v[2]).length,end=m.index+v.index+v[0].length-1;list.push([at,end-n]);at=end; }
        list.push([at,m.index+m[0].length]);
      }
      return list;
    }
    if (!/[,;\t|]/.test(source)) return list;
    let end=0;
    if (table(source,(r,c,a,b)=>{if (a>end) list.push([end,a]);end=b})) { if (end<source.length) list.push([end,source.length]);return list; }
    if (source.includes('"')) for (const m of source.matchAll(/(?<=^|[,;\t|])"((?:[^"]|"")*)"(?=[,;\t|\r\n]|$)/gm)) list.push([m.index,m.index+1],[m.index+m[0].length-1,m.index+m[0].length]);
    return list;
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

  // Signs that a line holds text in another notation: \n, \", &quot; or %40.
  const written=/\\"|\\r\\n|(?<!\\)\\[nrt](?=[A-Z\d\\\s"'{\[<-]|\w+\s?[:=])|&(?:quot|apos|#(?:[xX]0*(?:9|[aA]|[dD]|22|27)|0*(?:9|10|13|34|39)));|%(?:0[ADad]|22|3[ADad]|40|5[Cc]|7[Bb])/;
  const notation=/\\u[\da-f]{4}|\\["\\/bfnrt]|&(?:quot|apos|amp|lt|gt|#x[\da-f]{1,5}|#\d{1,6});|(?:%[\da-f]{2})+/gi;
  const plain={n:'\n',r:'\r',t:'\t',b:' ',f:' '},entity={quot:'"',apos:"'",amp:'&',lt:'<',gt:'>'};

  // A value that is a message of its own: several words, a few words with fields, more
  // than one line, or a record with separators.
  const message=s=>s.length>=16&&s.length<200000&&(/^\s*\S+(?:\s+\S+){5}/.test(s)||/^\s*\S+(?:\s+\S+){2}/.test(s)&&/\w=\S|\w: \S|\d:\d\d/.test(s)||
    /\S[ \t]*\r?\n[ \t]*\S/.test(s)||/^[^;|,\t]+(?:([;|\t])[^;|\t]*)(?:\1[^;|\t]*){2}/.test(s)||/^(?:[^,\s]+,){3}/.test(s)||/(?:[\w.-]+=[^\s;|,=]+[;|,& ]+){2}[\w.-]+=/.test(s));

  // Messages that a log carries inside another notation, decoded and placed below each
  // other: JSON strings, quoted CSV cells, and lines with escapes, XML entities or URL
  // encoding. Such a message then reads like the original log, also when it is JSON itself.
  // place(a,b) gives the range in the source, or null. ranges lists the places that were
  // read. Returns null without such text.
  function unpack(source) {
    if (!/\\[nrt"u]|"[^"]{16}|""|&(?:quot|apos|#)|%[\da-f]{2}/i.test(source)) return null;
    const pieces=[];
    // Strings of a JSON text. kind 0: JSON string, 1: CSV cell, 2: line.
    const strings=(from,to)=>{
      let start=-1,escaped=false;
      for (let i=from;i<to;i++) {
        const c=source.charCodeAt(i);
        if (c===92&&start>=0) { if ('nrt"u'.includes(source[i+1]||' ')) escaped=true;i++; }
        else if (c===34) {
          if (start<0) { start=i+1;escaped=false; }
          else {
            const text=source.slice(start,i);
            // A message is a value. A name in front of a colon is not.
            if (escaped||written.test(text)||message(text)&&!/^\s*:/.test(source.slice(i+1,i+9))) pieces.push([start,i,0]);
            start=-1;
          }
        }
      }
    };
    if (json(source)) strings(0,source.length);
    else {
      // Quoted cells may span lines. The other lines are read one by one.
      const cells=[];
      if (source.includes('"')) for (const m of source.matchAll(/(?<=^|[,;\t])"((?:[^"]|"")*)"(?=[,;\t\r\n]|$)/gm))
        if (m[1].includes('""')||message(m[1])&&!jsonLine(source.slice(source.lastIndexOf('\n',m.index)+1,m.index+m[0].length))) cells.push([m.index+1,m.index+m[0].length-1,1]);
      pieces.push(...cells);let k=0;
      for (let from=0;from<source.length;) {
        let to=source.indexOf('\n',from);if (to<0) to=source.length;
        while (k<cells.length&&cells[k][1]<from) k++;
        const line=source.slice(from,to);
        if (!(k<cells.length&&cells[k][0]<to)) {
          if (line.includes('\\')&&jsonLine(line)) strings(from,to);
          else if (written.test(line)) pieces.push([from,to,2]);
        }
        from=to+1;
      }
    }
    if (!pieces.length) return null;
    const at=new Int32Array(pieces.reduce((n,p)=>n+p[1]-p[0]+1,1)),parts=[],ends=[],own=[];let k=0;
    const add=(text,from,size)=>{parts.push(text);for (let i=0;i<text.length;i++) at[k++]=from+Math.floor(i*size/text.length)};
    for (const [from,to,kind] of pieces) {
      const text=source.slice(from,to);let last=0;const first=parts.length;
      const copy=n=>{if (n>last) { parts.push(text.slice(last,n));for (let i=last;i<n;i++) at[k++]=from+i; }last=n};
      for (const m of text.matchAll(kind===1?/""/g:notation)) {
        const t=m[0];let value='';
        if (kind===0&&t[0]!=='\\') continue;
        copy(m.index);last=m.index+t.length;
        if (t==='""') value='"';
        else if (t[1]==='u'&&t[0]==='\\') value=String.fromCharCode(parseInt(t.slice(2),16)||32);
        else if (t[0]==='\\') value=plain[t[1]]||t[1];
        else if (t[1]==='#') value=String.fromCodePoint(Math.min(0x10ffff,parseInt(t[2]==='x'||t[2]==='X'?t.slice(3):t.slice(2),t[2]==='x'||t[2]==='X'?16:10)||32));
        else if (t[0]==='&') value=entity[t.slice(1,-1).toLowerCase()];
        else {
          // Every character of a URL sequence keeps its own place.
          let whole;try { whole=decodeURIComponent(t); } catch { whole=null; }
          if (whole===null) { add(t,from+m.index,t.length);continue; }
          let n=from+m.index;for (const c of whole) { const size=new TextEncoder().encode(c).length*3;add(c,n,size);n+=size; }
          continue;
        }
        add(value,from+m.index,t.length);
      }
      copy(text.length);
      // JSON in a cell and a table in a JSON string have escapes that only make sense in
      // the decoded text, so nothing outside may decide about their parts.
      if (kind===1&&/^\s*[{[]/.test(text)||kind===0&&text.length<4e6&&/[\r\n]|\\n/.test(text)&&table(parts.slice(first).join(''))) own.push([from,to]);
      // The line end between two pieces stands for the end of the piece.
      ends.push(k);at[k++]=to;parts.push('\n');
    }
    own.sort((a,b)=>a[0]-b[0]);
    return {text:parts.join(''),own,ranges:pieces.map(p=>[p[0],p[1]]).sort((a,b)=>a[0]-b[0]),place(a,b) {
      let l=0,h=ends.length;while (l<h) { const m=(l+h)>>1;if (ends[m]<a) l=m+1;else h=m; }
      const end=Math.min(b,ends[l]??a);
      return a<end?[at[a],at[end]]:null;
    }};
  }

  // A letter with a diacritic counts as a letter in the rules, so tom\u00e1s reads as one word.
  // Every character keeps its place. The models read the text as it is.
  const accents=/[\u00c0-\u024f\u1e00-\u1eff]/g,special={'\u00f8':'o','\u00d8':'O','\u0142':'l','\u0141':'L','\u0111':'d','\u0110':'D','\u00f0':'d','\u00d0':'D','\u00df':'s','\u00e6':'a','\u00c6':'A','\u0153':'o','\u0152':'O','\u00fe':'t','\u00de':'T','\u0131':'i','\u00d7':'\u00d7','\u00f7':'\u00f7'};
  const fold=s=>s.replace(accents,c=>{const d=special[c]||c.normalize('NFD')[0];return d.length===1?d:c});

  // The escapes of JSON texts inside JSON strings, as ranges of the source per level. On
  // the second level \\\" is one quote, and a mask that cuts it breaks the inner text.
  function nested(source, from, to) {
    const levels=[],areas=[],marks=[];
    const walk=(text,first,last,depth)=>{
      let start=-1;
      for (let i=0;i<text.length;i++) {
        const c=text.charCodeAt(i);
        if (c===92&&start>=0) { i++;continue; }
        if (c!==34) continue;
        if (start<0) { start=i+1;continue; }
        const a=start,b=i;start=-1;
        if (depth>8||b-a<4||!/^\s*[{[]/.test(text.slice(a,a+40))||text.indexOf('\\"',a)<0&&text.indexOf('\\',a)<0) continue;
        const out=[],s=[],e=[],units=[];
        for (let k=a;k<b;k++) {
          if (text[k]!=='\\') { out.push(text[k]);s.push(first(k));e.push(last(k));continue; }
          const n=text[k+1]==='u'?6:2;
          out.push(n===6?String.fromCharCode(parseInt(text.slice(k+2,k+6),16)):plain[text[k+1]]||text[k+1]);
          s.push(first(k));e.push(last(k+n-1));k+=n-1;
        }
        const inner=out.join('');
        if (!json(inner)) continue;
        (areas[depth]||(areas[depth]=[])).push([first(a),last(b-1)]);
        for (const m of inner.matchAll(/\\(?:u[\da-f]{4}|[^u])|"/gi)) if (m[0]==='"') marks.push(s[m.index]);else units.push({start:s[m.index],end:e[m.index+m[0].length-1],letter:m[0].length===6});
        if (units.length) (levels[depth]||(levels[depth]=[])).push(...units);
        walk(inner,k=>s[k],k=>e[k],depth+1);
      }
    };
    const text=source.slice(from,to);
    if (holds(text)) walk(text,k=>from+k,k=>from+k+1,1);
    marks.sort((a,b)=>a-b);
    // mark: the first quote of an inner text from a place on. find: the escape around a place.
    return {depth(at) {
      for (let d=areas.length-1;d>0;d--) {
        const list=areas[d]||[];let l=0,h=list.length;
        while (l<h) { const m=(l+h)>>1;if (list[m][1]<at) l=m+1;else h=m; }
        if (l<list.length&&list[l][0]<=at) return d;
      }
      return 0;
    },mark(at) {
      let l=0,h=marks.length;while (l<h) { const m=(l+h)>>1;if (marks[m]<at) l=m+1;else h=m; }
      return marks[l]??Infinity;
    },find(at) {
      for (let d=levels.length-1;d>0;d--) {
        const list=levels[d]||[];let l=0,h=list.length;
        while (l<h) { const m=(l+h)>>1;if (list[m].end<=at) l=m+1;else h=m; }
        if (l<list.length&&list[l].start<at) return list[l];
      }
      return null;
    }};
  }

  // Escapes in JSON strings, such as \" and \u00e9. A mask may not start or end inside one.
  function escapes(source) {
    let whole=null,from=0,to=-1,strict=false,deeper=null;
    const inside=at=>{
      if (whole??=json(source)) { if (to<0) { to=source.length;deeper=null; }return true; }
      if (at<from||at>=to) {
        from=source.lastIndexOf('\n',at-1)+1;to=source.indexOf('\n',at);if (to<0) to=source.length;
        strict=jsonLine(source.slice(from,to));deeper=null;
      }
      return strict;
    };
    const inner=at=>{ if (!inside(Math.max(0,at-1))) return null;return deeper??=nested(source,from,to); };
    // How many JSON strings with JSON surround this place?
    const depth=at=>{ return inner(at)?.depth(at)||0; };
    const odd=at=>{let n=0;while(source[at-n]==='\\')n++;return n%2===1};
    // The escape around a position, or null when the position is a normal border.
    const around=at=>{
      const near=source.slice(Math.max(0,at-40),at+1).includes('\\\\')&&inner(at)?.find(at);
      if (near) return near;
      if (source[at-1]==='\\'&&odd(at-1)&&inside(at-1)) return {start:at-1,end:at+(source[at]==='u'?5:1),letter:source[at]==='u'};
      for (let k=2;k<=5;k++) if (source[at-k+1]==='u'&&source[at-k]==='\\') return odd(at-k)&&inside(at-k)?{start:at-k,end:at-k+6,letter:true}:null;
      return null;
    };
    // The closing quote of the string around a value, or -1.
    const quote=(from,to)=>{
      if (source.slice(from,to).includes('\\"')&&inner(from)) { const q=deeper.mark(from);if (q<to) return q; }
      for (let q=from;q<to;q++) if (source.charCodeAt(q)===34&&!odd(q-1)) return inside(q)?q:-1;
      return -1;
    };
    return {around,quote,depth,fit(span){
      const a=around(span.start),b=around(span.end);
      if (a) span.start=a.letter?a.start:a.end;
      if (b) span.end=b.letter?b.end:b.start;
      return span.start<span.end;
    }};
  }

  return {csv,table,walls,validate,escapes,flat,fold,unpack};
})();
if (typeof module !== 'undefined') module.exports = LogFormats;

