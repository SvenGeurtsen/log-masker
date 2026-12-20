'use strict';

const LogMasker = (() => {
  const rules = [
    ['SECRET', /\b(?:bearer|basic)[ \t]+([a-z0-9._~+\/=-]+)/gi],
    ['SECRET', /\b(?:authorization|x-api-key|api[_-]?key|password|passwd|secret|access[_-]?token|token)\b["']?[ \t]*[:=][ \t]*("(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|(?:bearer|basic)[ \t]+[^\s,;"}]+|[^\s,;"}']+)/gi],
    ['EMAIL', /(?<![\w.%+-])[\w.%+-]+@[\w.-]+\.[a-z]{2,}\b/gi],
    ['IP', /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/g]
  ];

  const token = /\[[A-Z]+_\d{3,}\]/g;

  function scan(source) {
    const matches = [];
    for (const [type, pattern] of rules) {
      for (const hit of source.matchAll(pattern)) {
        const value = hit[1] ?? hit[0];
        const quoted = /^["']/.test(value);
        const trim = quoted ? 1 : 0;
        if (value.length <= 2 * trim) continue;
        if (type === 'IP' && value.split('.').some(part => Number(part) > 255)) continue;
        const start = hit.index + hit[0].length - value.length + trim;
        matches.push({ type, start, end: start + value.length - 2 * trim });
      }
    }
    return matches.sort((a, b) => a.start - b.start || b.end - a.end);
  }

  function mask(source) {
    const reserved = new Set(source.match(token));
    const counters = new Map();
    const labels = new Map();
    const mapping = new Map();
    const counts = {};
    let offset = 0;
    const chunks = [];
    for (const { type, start, end } of scan(source)) {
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

  return { mask, restore };
})();
if (typeof module !== 'undefined') module.exports = LogMasker;
