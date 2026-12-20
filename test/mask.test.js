const test = require('node:test');
const assert = require('node:assert/strict');
const { mask } = require('../mask.js');

test('keeps correlations across events and preserves ports', () => {
  const source = 'src=192.0.2.7:80 dst=203.0.113.1\r\nsrc=192.0.2.7';
  assert.equal(mask(source).text, 'src=[IP_001]:80 dst=[IP_002]\r\nsrc=[IP_001]');
});
test('uses a distinct label series for email', () => {
  assert.equal(mask('192.0.2.7 ops+lab@example.org').text, '[IP_001] [EMAIL_001]');
});
test('leaves unrelated text unchanged', () => {
  for (const s of ['', '✓ DENY 10:34:27', 'x\t<message>']) assert.equal(mask(s).text, s);
});
test('checks IPv4 octets and boundaries', () => {
  assert.equal(mask('256.0.0.1 1.2.3.4.5 255.255.255.255.').text, '256.0.0.1 1.2.3.4.5 [IP_001].');
});
