// Cases at the top level, in nested describes and skipped, using the one
// package the prepare step installed through the egress proxy.
const test = require('node:test');
const assert = require('node:assert');
const ms = require('ms');

test('top level', () => {
  assert.strictEqual(ms('1s'), 1000);
});

test.describe('outer', () => {
  test.describe('inner group', () => {
    test('deep case', () => {
      assert.strictEqual(ms(60000), '1m');
    });
  });
  test('sibling', () => {});
});

test('skipped one', { skip: true }, () => {});
