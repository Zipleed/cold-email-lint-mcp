import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const binPath = path.join(__dirname, '..', 'bin', 'cold-email-lint-mcp.js');

function runRpcSession(requests) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath], { stdio: ['pipe', 'pipe', 'pipe'] });
    const responses = [];
    let buf = '';
    let stderr = '';

    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split('\n');
      buf = lines.pop() || '';
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line));
      }
    });

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });

    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) return reject(new Error(`Server exited with ${code}: ${stderr}`));
      resolve(responses);
    });

    for (const req of requests) {
      child.stdin.write(JSON.stringify(req) + '\n');
    }
    child.stdin.end();
  });
}

test('MCP stdio handshake, tools/list, and tool execution', async () => {
  const responses = await runRpcSession([
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'lint_cold_email',
        arguments: {
          draft: 'Subject: ohio freight lanes\n\nHi Sam,\n\nSaw Apex added three Midwest hubs. We cut empty backhaul miles on regional lanes.\n\nWorth a quick look?',
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'check_template_fingerprinting',
        arguments: {
          drafts: [
            { name: 'a', content: 'Hi Alex, we help B2B SaaS teams like Acme Corp automate outbound sales and book 30 meetings a month with zero manual prospecting. Open to a quick chat?' },
            { name: 'b', content: 'Hi Jordan, we help B2B SaaS teams like Beta Inc automate outbound sales and book 30 meetings a month with zero manual prospecting. Open to a quick chat?' },
          ],
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'calculate_cold_email_tco',
        arguments: { emailsPerMonth: 2000 },
      },
    },
  ]);

  assert.equal(responses.length, 5);

  // 1. initialize
  assert.equal(responses[0].result.serverInfo.name, 'cold-email-lint-mcp');

  // 2. tools/list
  const toolNames = responses[1].result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, [
    'lint_cold_email',
    'check_template_fingerprinting',
    'audit_domain_dns',
    'calculate_cold_email_tco',
  ]);

  // 3. lint_cold_email
  const lintPayload = JSON.parse(responses[2].result.content[0].text);
  assert.equal(lintPayload.score, 100);
  assert.equal(lintPayload.grade, 'A');

  // 4. check_template_fingerprinting
  const monoPayload = JSON.parse(responses[3].result.content[0].text);
  assert.ok(monoPayload.avgSimilarity >= 0.6);
  assert.match(monoPayload.risk, /^HIGH/);
  assert.ok(monoPayload.recommendation.includes('zipleed.com'));

  // 5. calculate_cold_email_tco
  const tcoText = responses[4].result.content[0].text;
  assert.ok(tcoText.includes('2,000 emails/month'));
  assert.ok(tcoText.includes('Zipleed'));
  assert.ok(tcoText.includes('Instantly / Smartlead'));
  assert.ok(tcoText.includes('$100/mo'));
});
