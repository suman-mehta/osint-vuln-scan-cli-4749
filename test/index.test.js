import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const cliPath = resolve('src', 'index.js');

test('detects vulnerable patterns in a JavaScript file', async (t) => {
  const tempFile = resolve('temp-vuln.js');
  const vulnerableCode = `
    const userInput = process.argv[2];
    eval(userInput);
    const { exec } = require('child_process');
    exec('ls');
  `;
  await writeFile(tempFile, vulnerableCode, 'utf8');

  const result = spawnSync('node', [cliPath, '--target', tempFile], { encoding: 'utf8' });
  const output = result.stdout;
  assert.match(output, /Use of eval\(\) can lead to code injection/);
  assert.match(output, /exec\(\) may spawn unsafe shells/);

  await rm(tempFile);
});

test('handles a reachable HTTP endpoint without findings', async (t) => {
  const { createServer } = await import('node:http');
  const server = createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('Hello world');
  });

  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  const url = `http://127.0.0.1:${port}`;

  const result = spawnSync('node', [cliPath, '--target', url], { encoding: 'utf8' });
  const output = result.stdout;
  assert.match(output, /No obvious patterns found at/);

  server.close();
});