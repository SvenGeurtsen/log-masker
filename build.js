'use strict';

const { readFileSync, mkdirSync, writeFileSync } = require('node:fs');
const read = file => readFileSync(file, 'utf8');
const page = read('index.html')
  .replace('<link rel="stylesheet" href="style.css">', () => '<style>' + read('style.css') + '</style>')
  .replace(/<script src="(mask|app)\.js"><\/script>/g, (_, file) =>
    '<script>\n' + read(file + '.js') + '\n</script>');
if (/<script src=|<link rel="stylesheet"/.test(page)) throw Error('External asset in build');
mkdirSync('dist', { recursive: true });
writeFileSync('dist/Log-Masker.html', page);
