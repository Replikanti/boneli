// An exception after the last test ended: Node exits 1.
const test = require('node:test');

test('passes before the late error', () => {});

setTimeout(() => {
  throw new Error('late');
}, 50);
