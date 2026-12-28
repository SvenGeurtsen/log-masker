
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

  return {csv,validate};
})();
if (typeof module !== 'undefined') module.exports = LogFormats;

