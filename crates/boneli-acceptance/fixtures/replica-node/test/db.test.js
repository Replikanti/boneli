// The run's own database copy: its URL and the server behind it.
const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');

test('database url names a copy', () => {
  const url = process.env.DATABASE_URL || '';
  assert.match(url, /^postgresql:\/\/postgres@127\.0\.0\.1:5432\/[a-z][a-z0-9_]*$/);
});

test('postgres accepts a connection', async () => {
  await new Promise((resolve, reject) => {
    const socket = net.connect(5432, '127.0.0.1', () => {
      socket.end();
      resolve();
    });
    socket.on('error', reject);
  });
});
