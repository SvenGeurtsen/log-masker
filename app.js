'use strict';

const el = id => document.getElementById(id);
const input = el('source');
const output = el('result');
const terms = el('terms');
const say = text => { el('message').textContent = text; };
let session;

function reset() {
  session = null;
  output.replaceChildren();
  el('heading').textContent = 'Masked log';
  el('counts').replaceChildren();
  el('total').textContent = '';
  el('lines').textContent = input.value ? input.value.split('\n').length + ' lines' : '';
  el('termsCount').textContent = terms.value ? '(' + terms.value.split('\n').filter(Boolean).length + ')' : '';
  for (const id of ['copy', 'save', 'restore', 'export']) el(id).disabled = true;
  say('Ready to mask');
}
input.oninput = terms.oninput = reset;
el('clear').onclick = () => {
  input.value = terms.value = '';
  reset();
  input.focus();
};
el('sample').onclick = () => {
  terms.value = '';
  input.value = [
    '08:41:06  VPN    event=login_failed',
    'src=192.0.2.18 user=alex host=lab-west',
    '',
    '08:41:23  VPN    event=login_success',
    'src=192.0.2.18 user=alex',
    'contact=alex@example.org',
    '',
    '08:42:11  PROXY  action=deny',
    'dst=203.0.113.8 token=demo-value'
  ].join('\n');
  reset();
};
el('select').onclick = () => {
  const value = input.value.slice(input.selectionStart, input.selectionEnd);
  if (!value.trim() || value.includes('\n')) return say('Select text within one line of the original log.');
  if (!terms.value.split('\n').includes(value)) terms.value += (terms.value ? '\n' : '') + value;
  el('manual').open = true;
  reset();
  say('Selection added. Run Mask log again.');
};
el('run').onclick = () => {
  reset();
  if (!input.value.trim()) return say('Paste a log or load the example.');
  try {
    session = LogMasker.mask(input.value, terms.value.split('\n').filter(Boolean));
  } catch (error) {
    return say(error instanceof RangeError ? error.message : 'Masking failed. Check the input.');
  }
  const fragments = document.createDocumentFragment();
  for (const piece of session.text.split(/(\[[A-Z0-9]+_\d{3,}\])/g)) {
    if (session.mapping.has(piece)) {
      const mark = document.createElement('mark');
      mark.textContent = piece;
      fragments.append(mark);
    } else fragments.append(piece);
  }
  output.append(fragments);
  let total = 0;
  for (const [type, count] of Object.entries(session.counts)) {
    const badge = document.createElement('span');
    badge.textContent = type + ' × ' + count;
    el('counts').append(badge);
    total += count;
  }
  el('total').textContent = total + ' matches';
  for (const id of ['copy', 'save', 'restore', 'export']) el(id).disabled = false;
  say(total ? 'Check for missed details.' : 'No matches. Review the full log.');
};
el('restore').onclick = () => {
  output.textContent = LogMasker.restore(session.text, session.mapping);
  el('heading').textContent = 'Restored log';
  for (const id of ['copy', 'save', 'restore', 'export']) el(id).disabled = true;
  say('Original values visible. Run Mask log again to hide them.');
};
el('copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText(session.text);
    say('Masked log copied.');
  } catch { say('Clipboard unavailable. Select the result and copy manually.'); }
};
function download(text, filename) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([text], {type:'text/plain;charset=utf-8'}));
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}
el('save').onclick = () => download(session.text, 'masked.txt');
reset();

el('open').onclick = () => el('files').click();
el('files').onchange = async event => {
  const files = Array.from(event.target.files);
  event.target.value = '';
  if (!files.length) return;
  const limit = files.length === 1 ? 4 : 1;
  if (files.reduce((sum, f) => sum + f.size, 0) > limit * 1024 * 1024) {
    return say('Choose up to 1 MiB total, or a single masked file up to 4 MiB for restore.');
  }
  const before = input.value;
  try {
    const parts = await Promise.all(files.map(async file => {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
      if (text.includes('\0')) throw Error('binary');
      return text;
    }));
    if (input.value !== before) return say('Text changed during import. Open files again.');
    input.value = parts.join('\n');
    reset();
    say(files.length === 1 ? 'File loaded.' : 'Files combined in a single session.');
  } catch { say('Choose UTF-8 text files only.'); }
};

el('export').onclick = () => download(LogMasker.pack(session), 'mapping.private.json');
el('import').onclick = () => el('mapping').click();
el('mapping').onchange = async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  if (file.size > 16 * 1024 * 1024) return say('Mapping file too large.');
  const before = input.value;
  try {
    const serialized = await file.text();
    if (input.value !== before) return say('Input changed. Load mapping again.');
    const restored = LogMasker.unpack(input.value, serialized);
    reset();
    output.textContent = restored;
    el('heading').textContent = 'Restored log';
    say('Original values visible. Clear all when finished.');
  } catch { say('Open the unedited masked log and its matching mapping.'); }
};
