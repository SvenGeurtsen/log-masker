'use strict';

const LogMasker = (() => {
  const rules = [
    ['EMAIL', /(?<![\w.%+-])[\w.%+-]+@[\w.-]+\.[a-z]{2,}\b/gi],
    ['IP', /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/g]
  ];

  function mask(source) {
    let text = source;
    for (const [type, pattern] of rules) {
      const labels = new Map();
      text = text.replace(pattern, value => {
        if (type === 'IP' && value.split('.').some(part => Number(part) > 255)) return value;
        if (!labels.has(value)) {
          labels.set(value, '[' + type + '_' + String(labels.size + 1).padStart(3, '0') + ']');
        }
        return labels.get(value);
      });
    }
    return { text };
  }

  return { mask };
})();
if (typeof module !== 'undefined') module.exports = LogMasker;
