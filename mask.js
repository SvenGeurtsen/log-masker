'use strict';

const LogMasker = (() => {
  const rules = [
    ['SECRET', /\b(?:bearer|basic)[ \t]+([a-z0-9._~+\/=-]+)/gi],
    ['SECRET', /\b(?:authorization|x-api-key|api[_-]?key|password|passwd|secret|access[_-]?token|token)\b["']?[ \t]*[:=][ \t]*("(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|(?:bearer|basic)[ \t]+[^\s,;"}]+|[^\s,;"}']+)/gi],
    ['MAC', /\b(?:[\da-f]{2}[:-]){5}[\da-f]{2}\b/gi],
    ['IPV6', /(?<![\w:])[\da-f:]{2,39}(?![\w:])/gi],
    ['USER', /\b(?:user(?:name)?|account|actor|principal)\b["']?[ \t]*[:=][ \t]*("[^"\r\n]+"|'[^'\r\n]+'|[^\s,;"}']+)/gi],
    ['HOST', /\b(?:host(?:name)?|computer|device)\b["']?[ \t]*[:=][ \t]*("[^"\r\n]+"|'[^'\r\n]+'|[^\s,;"}']+)/gi],
    ['EMAIL', /(?<![\w.%+-])[\w.%+-]+@[\w.-]+\.[a-z]{2,}\b/gi],
    ['IP', /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/g]
  ];

  const token = /\[[A-Z0-9]+_\d{3,}\]/g;

  function scan(source, extra) {
    const matches = [];
    for (const [type, pattern] of rules) {
      for (const hit of source.matchAll(pattern)) {
        const value = hit[1] ?? hit[0];
        const quoted = /^["']/.test(value);
        const trim = quoted ? 1 : 0;
        if (value.length <= 2 * trim) continue;
        if (type === 'IPV6') {
          if (!value.includes(':')) continue;
          try { new URL('http://[' + value + ']/'); } catch { continue; }
        }
        if (type === 'IP' && value.split('.').some(part => Number(part) > 255)) continue;
        const start = hit.index + hit[0].length - value.length + trim;
        matches.push({ type, start, end: start + value.length - 2 * trim });
      }
    }
    for (const value of new Set(extra)) {
      if (!value.trim()) continue;
      let at = 0;
      while ((at = source.indexOf(value, at)) !== -1) {
        matches.push({ type: 'CUSTOM', start: at, end: at + value.length });
        at += value.length;
      }
    }
    return matches.sort((a, b) => a.start - b.start || b.end - a.end);
  }

  function mask(source, extra = []) {
    const reserved = new Set(source.match(token));
    const counters = new Map();
    const labels = new Map();
    const mapping = new Map();
    const counts = {};
    let offset = 0;
    const chunks = [];
    for (const { type, start, end } of scan(source, extra)) {
      if (start < offset) continue;
      const value = source.slice(start, end);
      const key = type + '/' + value;
      if (!labels.has(key)) {
        let n = counters.get(type) || 0;
        let label;
        do {
          label = '[' + type + '_' + String(++n).padStart(3, '0') + ']';
        } while (reserved.has(label));
        counters.set(type, n);
        labels.set(key, label);
        mapping.set(label, value);
      }
      counts[type] = (counts[type] || 0) + 1;
      chunks.push(source.slice(offset, start), labels.get(key));
      offset = end;
    }
    chunks.push(source.slice(offset));
    return { text: chunks.join(''), mapping, counts };
  }

  function restore(text, mapping) {
    return text.replace(token, label => mapping.get(label) ?? label);
  }

  function pack({ text, mapping }) {
    return JSON.stringify({ format: 'log-masker/1', text, pairs: [...mapping] });
  }

  function unpack(text, json) {
    const data = JSON.parse(json);
    if (data.format !== 'log-masker/1' || data.text !== text || !Array.isArray(data.pairs)) {
      throw Error('Mapping mismatch');
    }
    const mapping = new Map();
    for (const pair of data.pairs) {
      if (!Array.isArray(pair) || pair.length !== 2) throw Error('Invalid entry');
      const [key, value] = pair;
      if (typeof key !== 'string' || !/^\[[A-Z0-9]+_\d{3,}\]$/.test(key) ||
          typeof value !== 'string' || mapping.has(key)) throw Error('Invalid pair');
      mapping.set(key, value);
    }
    let size = text.length;
    for (const [label] of text.matchAll(token)) {
      size += mapping.get(label)?.length || 0;
      if (size > 16 * 1024 * 1024) throw Error('Restored document too large');
    }
    return restore(text, mapping);
  }

  return { mask, restore, pack, unpack };
})();
if (typeof module !== 'undefined') module.exports = LogMasker;
