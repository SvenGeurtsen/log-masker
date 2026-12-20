'use strict';

const LogMasker = (() => {
  const rules = [
    ['EMAIL', /[\w.%+-]+@[\w.-]+\.[a-z]{2,}\b/gi],
    ['IP', /\b(?:\d{1,3}\.){3}\d{1,3}\b/g]
  ];

  function mask(source) {
    let text = source;
    for (const [type, pattern] of rules) {
      const labels = new Map();
      text = text.replace(pattern, value => {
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
