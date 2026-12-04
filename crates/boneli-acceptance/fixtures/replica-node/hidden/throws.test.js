// A parent that throws after its passing subtest: Node exits 1 and its
// report holds the passing child and no failed case.
const test = require('node:test');

test('parent', async (t) => {
  await t.test('child passes', () => {});
  throw new Error('after the subtest');
});
