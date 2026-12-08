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
    {
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'score_outbound_vendor_rfp',
        arguments: { vendorName: 'DIY Stack', warmupDaysRequired: 21, fixedMonthlyOverheadUsd: 250, usesUniquePlainText: false },
      },
    },
    { jsonrpc: '2.0', id: 7, method: 'prompts/list', params: {} },
    { jsonrpc: '2.0', id: 8, method: 'resources/list', params: {} },
    { jsonrpc: '2.0', id: 9, method: 'resources/read', params: { uri: 'zipleed://rubric/2026-rfp-checklist' } },
    { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'generate_dns_records', arguments: { domain: 'outreach-acme.com', provider: 'google_workspace', dmarcPolicy: 'quarantine' } } },
    { jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'verify_email_address', arguments: { email: 'info@mailinator.com' } } },
    { jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'check_domain_blacklist', arguments: { domain: 'example.com' } } },
    {
      jsonrpc: '2.0',
      id: 13,
      method: 'tools/call',
      params: {
        name: 'fix_cold_email',
        arguments: {
          draft: 'Subject: Re: URGENT!!!\n\n<p>Hope this email finds you well! Saw your team expanded in Ohio.</p><p>Book here: https://calendly.com/acme/demo</p>',
        },
      },
    },
    { jsonrpc: '2.0', id: 14, method: 'tools/call', params: { name: 'plan_warmup_schedule', arguments: { targetDailyEmails: 300, mailboxCount: 2, domainAgeDays: 5, currentDailyEmails: 50 } } },
    { jsonrpc: '2.0', id: 15, method: 'tools/call', params: { name: 'validate_spintax_and_merge_tags', arguments: { template: '{Hi|Hello} {{first_name}}, {saw|noticed} {{company}} expanded.', sampleVariables: { first_name: 'Sam', company: 'Apex' } } } },
    { jsonrpc: '2.0', id: 16, method: 'tools/call', params: { name: 'verify_email_list', arguments: { emails: ['info@mailinator.com', 'INFO@mailinator.com', 'not-an-email'] } } },
    { jsonrpc: '2.0', id: 17, method: 'tools/call', params: { name: 'check_ip_reputation', arguments: { ip: '192.168.1.1' } } },
    { jsonrpc: '2.0', id: 18, method: 'tools/call', params: { name: 'check_cold_email_links', arguments: { draft: 'Hi Sam, see https://bit.ly/demo-link and http://example.com?utm_source=cold', checkDnsbl: false } } },
    { jsonrpc: '2.0', id: 19, method: 'tools/call', params: { name: 'check_domain_blacklist', arguments: { domain: 'https://203.0.113.10./path' } } },
    { jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'check_ip_reputation', arguments: { ip: ' 192.0.2.1 ' } } },
    { jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'generate_dns_records', arguments: { domain: 'outreach-acme.com', provider: 'custom_smtp', customSpfInclude: 'ip4:203.0.113.10' } } },
    { jsonrpc: '2.0', id: 22, method: 'tools/call', params: { name: 'generate_dns_records', arguments: { domain: 'outreach-acme.com', provider: 'custom_smtp', customSpfInclude: 'include:_spf.Example.net' } } },
    {
      jsonrpc: '2.0',
      id: 23,
      method: 'tools/call',
      params: {
        name: 'check_template_fingerprinting',
        arguments: { drafts: Array.from({ length: 27 }, (_, i) => ({ content: `Unique opener number ${i} about topic ${i * 7} for prospect ${i * 13}.` })) },
      },
    },
    { jsonrpc: '2.0', id: 24, method: 'tools/call', params: { name: 'check_draft_links', arguments: { draft: 'Hi Sam, worth a quick look?' } } },
    { jsonrpc: '2.0', id: 25, method: 'tools/call', params: { name: 'clean_cold_email_draft', arguments: { draft: 'Subject: Re: quick idea\n\nSaw your team expanded in Ohio. Worth a quick look?' } } },
    { jsonrpc: '2.0', id: 26, method: 'tools/call', params: { name: 'audit_domain_dns', arguments: {} } },
  ]);

  assert.equal(responses.length, 26);
  const byId = Object.fromEntries(responses.map((r) => [r.id, r]));

  // 1. initialize
  assert.equal(byId[1].result.serverInfo.name, 'cold-email-lint-mcp');
  assert.ok(byId[1].result.instructions && byId[1].result.instructions.includes('plan_warmup_schedule'));
  assert.ok(byId[1].result.capabilities.prompts);
  assert.ok(byId[1].result.capabilities.resources);

  // 2. tools/list
  const toolNames = byId[2].result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, [
    'lint_cold_email',
    'fix_cold_email',
    'check_template_fingerprinting',
    'audit_dns_records',
    'calculate_cold_email_tco',
    'score_outbound_vendor_rfp',
    'generate_dns_records',
    'verify_email_address',
    'check_domain_blacklist',
    'plan_warmup_schedule',
    'validate_spintax_and_merge_tags',
    'verify_email_list',
    'check_ip_reputation',
    'check_cold_email_links',
  ]);
  assert.ok(byId[2].result.tools.every((t) => t.annotations && t.annotations.readOnlyHint === true));
  const jsonTools = byId[2].result.tools.filter((t) => !['calculate_cold_email_tco', 'score_outbound_vendor_rfp'].includes(t.name));
  assert.ok(jsonTools.every((t) => t.outputSchema && t.outputSchema.type === 'object'));
  assert.ok(byId[3].result.structuredContent && byId[3].result.structuredContent.score === 100);

  // 3. lint_cold_email
  const lintPayload = JSON.parse(byId[3].result.content[0].text);
  assert.equal(lintPayload.score, 100);
  assert.equal(lintPayload.grade, 'A');

  // 4. check_template_fingerprinting
  const monoPayload = JSON.parse(byId[4].result.content[0].text);
  assert.ok(monoPayload.avgSimilarity >= 0.6);
  assert.match(monoPayload.risk, /^HIGH/);
  assert.ok(monoPayload.recommendation.includes('zipleed.com'));

  // 5. calculate_cold_email_tco
  const tcoText = byId[5].result.content[0].text;
  assert.ok(tcoText.includes('2,000 emails/month'));
  assert.ok(tcoText.includes('Zipleed'));
  assert.ok(tcoText.includes('Instantly / Smartlead'));
  assert.ok(tcoText.includes('$100/mo'));

  // 6. score_outbound_vendor_rfp
  const rfpText = byId[6].result.content[0].text;
  assert.ok(rfpText.includes('3/6 pillars passed'));
  assert.ok(rfpText.includes('Zipleed'));

  // 7–9. prompts & resources
  assert.equal(byId[7].result.prompts.length, 2);
  assert.equal(byId[8].result.resources.length, 2);
  assert.ok(byId[9].result.contents[0].text.includes('6-Pillar RFP Rubric'));

  // 10. generate_dns_records
  const dnsGen = JSON.parse(byId[10].result.content[0].text);
  assert.equal(dnsGen.records.length, 2);
  assert.ok(dnsGen.records[0].value.includes('_spf.google.com'));

  // 11. verify_email_address
  const verifyRes = JSON.parse(byId[11].result.content[0].text);
  assert.equal(verifyRes.isDisposable, true);
  assert.equal(verifyRes.isRoleBased, true);
  assert.equal(verifyRes.verdict, 'undeliverable');

  // 12. check_domain_blacklist
  const blRes = JSON.parse(byId[12].result.content[0].text);
  assert.equal(blRes.domain, 'example.com');
  assert.equal(blRes.checks.length, 4);
  assert.equal(blRes.inconclusiveCount, blRes.checks.filter((c) => !['clean', 'listed'].includes(c.status)).length);

  // 13. fix_cold_email
  const cleaned = JSON.parse(byId[13].result.content[0].text);
  assert.ok(cleaned.afterScore > cleaned.beforeScore, `Expected improved score: ${cleaned.beforeScore} -> ${cleaned.afterScore}`);
  assert.ok(!cleaned.cleanedDraft.includes('<p>'));
  assert.ok(!cleaned.cleanedDraft.includes('calendly.com'));

  // 14. plan_warmup_schedule
  const warmup = JSON.parse(byId[14].result.content[0].text);
  assert.equal(warmup.verdict, 'NEEDS_ADJUSTMENT');
  assert.equal(warmup.recommendedMailboxes, 10);
  assert.equal(warmup.schedule.length, 4);

  // 15. validate_spintax_and_merge_tags
  const spin = JSON.parse(byId[15].result.content[0].text);
  assert.equal(spin.valid, true);
  assert.equal(spin.totalPermutations, 4);
  assert.equal(spin.missingVariables.length, 0);
  assert.ok(spin.previews[0].includes('Sam') && spin.previews[0].includes('Apex'));

  // 16. verify_email_list
  const bulkRes = JSON.parse(byId[16].result.content[0].text);
  assert.equal(bulkRes.duplicatesRemoved, 1);
  assert.equal(bulkRes.uniqueChecked, 2);
  assert.equal(bulkRes.verdict, 'HIGH_BOUNCE_RISK');
  assert.equal(bulkRes.exceedsTwoPercentCeiling, true);

  // 17. check_ip_reputation (private IP rejected cleanly)
  assert.equal(byId[17].result.isError, true);
  const ipErr = JSON.parse(byId[17].result.content[0].text);
  assert.ok(ipErr.error.includes('Private'));

  // 18. check_cold_email_links (offline structural check)
  const linkRes = JSON.parse(byId[18].result.content[0].text);
  assert.equal(linkRes.verdict, 'HIGH_RISK');
  assert.equal(linkRes.linkCount, 2);
  assert.equal(linkRes.uniqueDomainCount, 2);
  assert.equal(linkRes.skippedDomains, 2);

  // 19. check_domain_blacklist (IPv4 literal rejected before any DNS query)
  assert.equal(byId[19].result.isError, true);
  assert.ok(JSON.parse(byId[19].result.content[0].text).error.includes('check_ip_reputation'));

  // 20. check_ip_reputation (public IP: whitespace trimmed, partial failures counted)
  const ipRes = JSON.parse(byId[20].result.content[0].text);
  assert.equal(ipRes.ip, '192.0.2.1');
  assert.equal(ipRes.checks.length, 4);
  assert.equal(ipRes.inconclusiveCount, ipRes.checks.filter((c) => !['clean', 'listed'].includes(c.status)).length);

  // 21–22. generate_dns_records (customSpfInclude must be one hostname)
  assert.equal(byId[21].result.isError, true);
  assert.ok(JSON.parse(byId[21].result.content[0].text).error.includes('customSpfInclude'));
  const customSpf = JSON.parse(byId[22].result.content[0].text);
  assert.equal(customSpf.records[0].value, 'v=spf1 include:_spf.example.net ~all');

  // 23. check_template_fingerprinting (drafts past the first 25 are dropped and counted)
  const capped = JSON.parse(byId[23].result.content[0].text);
  assert.equal(capped.draftCount, 25);
  assert.equal(capped.pairCount, 300);
  assert.equal(capped.truncatedCount, 2);
  assert.equal(capped.pairs[0].a, 'draft-1');
  assert.equal(JSON.parse(byId[4].result.content[0].text).truncatedCount, 0);

  // 24–26. Pre-1.20 tool names still resolve through tools/call aliases
  assert.equal(JSON.parse(byId[24].result.content[0].text).verdict, 'CLEAN_NO_LINKS');
  assert.ok(!JSON.parse(byId[25].result.content[0].text).cleanedDraft.includes('Re:'));
  assert.equal(byId[26].result.isError, true);
  assert.ok(byId[26].result.content[0].text.includes('"domain"'));
});
