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
const { restore } = require('../mask.js');
test('skips labels already present and restores in one pass', () => {
  const source = '[IP_001] 192.0.2.3 [EMAIL_789] a@b.nl';
  const result = mask(source);
  assert.match(result.text, /\[IP_002\]/);
  assert.equal(restore(result.text, result.mapping), source);
});
test('handles more than 1000 unique values', () => {
  const source = Array.from({length: 2048}, (_, i) => 'actor' + i + '@example.net').join('\n');
  const result = mask(source);
  assert.equal(result.mapping.size, 2048);
  assert.equal(restore(result.text, result.mapping), source);
});
test('handles JSON strings, auth schemes and field delimiters', () => {
  const source = '{"password":"a \\"b\\" x@example.com"}\nAuthorization: Bearer abc.xyz\napi_key=q2; action=deny';
  const result = mask(source);
  assert.equal(result.text, '{"password":"[SECRET_001]"}\nAuthorization: [SECRET_002]\napi_key=[SECRET_003]; action=deny');
  assert.equal(restore(result.text, result.mapping), source);
});
test('does not continue on a different line', () => {
  assert.equal(mask('token=\nstatus=ok').text, 'token=\nstatus=ok');
});
test('distinguishes IPv6 and hardware addresses from times', () => {
  const s = '16:40:31 [2001:db8::7]:443 00:11:22:33:44:55 ::1';
  assert.equal(mask(s).text, '16:40:31 [[IPV6_001]]:443 [MAC_001] [IPV6_002]');
});
test('masks selected fields and treats user input as literal text', () => {
  const s = 'user="Sam Lee" host=workspace.local group=C++ team C++';
  const result = mask(s, ['C++', '']);
  assert.equal(result.text, 'user="[USER_001]" host=[HOST_001] group=[CUSTOM_001] team [CUSTOM_001]');
  assert.equal(restore(result.text, result.mapping), s);
});
const { pack, unpack } = require('../mask.js');
test('serializes mappings without interpreting replacement strings', () => {
  const s = 'password=$& token=abc';
  const result = mask(s);
  assert.equal(unpack(result.text, pack(result)), s);
  assert.throws(() => unpack(result.text + '!', pack(result)));
});
test('rejects invalid mapping data', () => {
  for (const pairs of [[['a', 'b']], [['[IP_001]', 3]], [null], '{}']) {
    assert.throws(() => unpack('x', JSON.stringify({format:'log-masker/1',text:'x',pairs})));
  }
});
test('a selection overlapping a credential cannot leak the remaining value', () => {
  const s = 'x password=blue-lagoon end';
  const result = mask(s, ['password=blue']);
  assert.equal(result.text, 'x [SECRET_001] end');
  assert.equal(restore(result.text, result.mapping), s);
});
test('spans covering the same characters are counted once', () => {
  const result = mask('user=sam@example.org', ['sam@example.org']);
  assert.equal(result.mapping.size, 1);
  assert.equal(Object.values(result.counts).reduce((a,b) => a+b), 1);
});
test('stops oversized work before returning a partial result', () => {
  assert.throws(() => mask('a'.repeat(1048577)), RangeError);
  assert.throws(() => mask('x', Array(101).fill('x')), RangeError);
  assert.throws(() => mask('x'.repeat(40001), ['x']), RangeError);
});
