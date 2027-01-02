
'use strict';

const AddressPolicy = (() => {
  // Decimal octets only. Never hand a log address to a resolver.
  function v4(text) {
    if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) return null;
    const octets = text.split('.').map(Number);
    return octets.some(n => n > 255) ? null : octets.map(n => n.toString(16).padStart(2, '0')).join('');
  }

  function v6(text) {
    if (!text.includes(':') || text.length > 45) return null;
    if (text.includes('.')) {
      const offset = text.lastIndexOf(':') + 1;
      const tail = v4(text.slice(offset));
      if (!tail) return null;
      text = text.slice(0, offset) + tail.slice(0, 4) + ':' + tail.slice(4);
    }
    const halves = text.split('::');
    if (halves.length > 2) return null;
    const parts = halves.map(h => h ? h.split(':') : []);
    const missing = 8 - parts.flat().length;
    if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
    const words = [...parts[0], ...Array(missing).fill('0'), ...(parts[1] || [])];
    if (words.some(w => !/^[0-9a-f]{1,4}$/i.test(w))) return null;
    return words.map(w => w.padStart(4, '0')).join('').toLowerCase();
  }

  // IANA special-purpose registries, 2026-12-21. Include multicast and reserved
  // space. Registry exceptions are special even when globally reachable.
  const table = [];
  function add(scope, prefixes) {
    for (const prefix of prefixes.split(' ')) {
      const [address, bits] = prefix.split('/');
      const hex = v4(address) || v6(address);
      const shift = BigInt(hex.length * 4 - Number(bits));
      table.push({scope, width:hex.length, shift, key:BigInt('0x' + hex) >> shift});
    }
  }
  add('PRIVATE', '10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7');
  add('SPECIAL', '0.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 192.0.0.0/24 192.0.2.0/24');
  add('SPECIAL', '192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3');
  add('SPECIAL', '2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20');
  add('PUBLIC', '2000::/3 0.0.0.0/0');
  table.sort((a,b) => Number(a.shift - b.shift));

  function parse(text) {
    let hex = v4(text) || v6(text);
    if (!hex) return null;
    if (hex.startsWith('00000000000000000000ffff')) hex = hex.slice(24);
    const number = BigInt('0x' + hex);
    const entry = table.find(r => r.width === hex.length && (number >> r.shift) === r.key);
    return { type: hex.length === 8 ? 'IP' : 'IPV6', hex, scope:entry?.scope || 'SPECIAL' };
  }

  // Every address in a text with its range: [start, end, scope]. The zone of fe80::1%eth0
  // belongs to it.
  function each(text, visit) {
    for (const m of text.matchAll(/(?<![\w:]|(?<!\.)\.)(?:(?=[\da-f]{0,4}:[\da-f:]*:)(?:[\da-f:]|\.(?!\.)){3,45}|(?:\d{1,3}\.){3}\d{1,3})(?![\w:]|\.\d)(?:%[\w.-]{1,24})?/gi)) {
      const value = m[0].split('%')[0].replace(/[.:]$/,''), a = parse(value) || parse(m[0].split('%')[0]);
      if (a) visit(m.index, m.index + m[0].length, a.scope, value);
    }
  }

  return { parse, each };
})();
if (typeof module !== 'undefined') module.exports = AddressPolicy;

