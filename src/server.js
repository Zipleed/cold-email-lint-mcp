import dns from 'node:dns/promises';
import { lintEmail, checkMonoculture, checkDomainDns } from 'cold-email-lint';

const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com', 'guerrillamail.com', '10minutemail.com', 'tempmail.com', 'temp-mail.org',
  'yopmail.com', 'trashmail.com', 'sharklasers.com', 'getnada.com', 'dispostable.com',
  'maildrop.cc', 'throwawaymail.com', 'fakeinbox.com', 'mintemail.com',
]);
const ROLE_PREFIXES = new Set([
  'info', 'sales', 'support', 'admin', 'contact', 'hello', 'help', 'billing',
  'noreply', 'no-reply', 'donotreply', 'marketing', 'team', 'office', 'hr', 'jobs', 'legal', 'privacy',
]);
const FREE_PROVIDERS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'live.com',
  'icloud.com', 'aol.com', 'proton.me', 'protonmail.com', 'qq.com', '163.com',
]);
const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'rebrand.ly', 'cutt.ly',
  'shorturl.at', 'rb.gy', 'is.gd', 'buff.ly', 'goo.gl', 'tiny.cc',
]);
const TRACKING_DOMAIN_HINTS = ['hubspotlinks.com', 'sendgrid.net', 'mailchi.mp', 'awstrack.me', 'mandrillapp.com', 'klclick.com'];
const DNSBL_IGNORE_CODES = new Set(['127.255.255.252', '127.255.255.254', '127.255.255.255', '127.0.0.1']);

export function generateDnsRecords({
  domain = '',
  provider = 'google_workspace',
  dmarcPolicy = 'quarantine',
  dmarcReportEmail = '',
  customSpfInclude = '',
} = {}) {
  const cleanDomain = String(domain || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(cleanDomain)) {
    return { error: 'Provide a valid sending domain (e.g., "outreach-acme.com").' };
  }
  const includes = [];
  if (provider === 'google_workspace') includes.push('include:_spf.google.com');
  else if (provider === 'microsoft_365') includes.push('include:spf.protection.outlook.com');
  if (customSpfInclude) {
    const cleanInc = String(customSpfInclude).trim().replace(/^include:/i, '');
    if (cleanInc) includes.push(`include:${cleanInc}`);
  }
  const spfValue = `v=spf1 ${includes.join(' ')} ~all`.replace(/\s+/g, ' ').trim();
  const ruaEmail = dmarcReportEmail && /@/.test(dmarcReportEmail) ? dmarcReportEmail.trim() : `dmarc@${cleanDomain}`;
  const policy = ['none', 'quarantine', 'reject'].includes(dmarcPolicy) ? dmarcPolicy : 'quarantine';
  const dmarcValue = `v=DMARC1; p=${policy}; rua=mailto:${ruaEmail}; pct=100; adkim=r; aspf=r`;

  const dkimNote =
    provider === 'google_workspace'
      ? 'Generate a 2048-bit DKIM key in Google Admin Console (Apps -> Google Workspace -> Gmail -> Authenticate email) and publish it at google._domainkey.' + cleanDomain
      : provider === 'microsoft_365'
        ? 'Enable DKIM in Microsoft 365 Defender (Policies -> Email authentication -> DKIM) and publish the selector1 and selector2 CNAME records.'
        : 'Generate a 2048-bit RSA DKIM keypair on your SMTP server and publish the public key at default._domainkey.' + cleanDomain;

  return {
    domain: cleanDomain,
    provider,
    records: [
      { type: 'TXT', host: '@', value: spfValue, purpose: 'SPF — authorizes sending servers' },
      { type: 'TXT', host: '_dmarc', value: dmarcValue, purpose: 'DMARC — instructs receivers how to handle unaligned mail' },
    ],
    dkimNextStep: dkimNote,
    deliverabilityNote:
      'Publish these records on dedicated secondary sending domains (never your primary corporate domain) and warm mailboxes for 14–21 days before cold volume—or use a pre-warmed mailbox pool (https://zipleed.com/glossary/warmed-mailbox-pool) to skip DNS and warmup.',
  };
}

export function planWarmupSchedule({
  targetDailyEmails = 300,
  mailboxCount = 0,
  domainAgeDays = 0,
  currentDailyEmails = 0,
} = {}) {
  const target = Math.max(10, Math.min(50000, Math.round(Number(targetDailyEmails) || 300)));
  const age = Math.max(0, Math.min(3650, Math.round(Number(domainAgeDays) || 0)));
  const current = Math.max(0, Math.min(50000, Math.round(Number(currentDailyEmails) || 0)));
  const safePerMailbox = 30;
  const recommendedMailboxes = Math.max(1, Math.ceil(target / safePerMailbox));
  const actualMailboxes = Number(mailboxCount) > 0 ? Math.round(Number(mailboxCount)) : recommendedMailboxes;
  const recommendedDomains = Math.max(1, Math.ceil(actualMailboxes / 3));
  const perMailboxDaily = +(target / actualMailboxes).toFixed(1);

  const flags = [];
  if (perMailboxDaily > 35) {
    flags.push(`UNSAFE_VOLUME_PER_MAILBOX: ${perMailboxDaily}/day per mailbox exceeds the 30/day cold-outreach safety ceiling (need at least ${recommendedMailboxes} mailboxes across ${Math.ceil(recommendedMailboxes / 3)} domains).`);
  }
  if (age < 14 && current > 0) {
    flags.push(`DOMAIN_TOO_NEW: Domain is ${age} days old; keep cold sending at 0/day and run warmup-only traffic until day 14.`);
  }
  if (current > 0 && target > current * 1.5 && target - current > 50) {
    flags.push(`RAMP_TOO_STEEP: Jumping from ${current}/day to ${target}/day exceeds the safe +25–30% weekly ramp limit.`);
  }

  const warmupDaysRemaining = Math.max(0, 14 - age);
  const schedule = [
    { phase: 'Week 1 (Days 1–7)', warmupPerMailbox: '5 -> 15/day', coldPerMailbox: age >= 14 ? '10/day' : '0/day (warmup only)' },
    { phase: 'Week 2 (Days 8–14)', warmupPerMailbox: '15 -> 25/day', coldPerMailbox: age >= 14 ? '20/day' : '0/day (warmup only)' },
    { phase: 'Week 3 (Days 15–21)', warmupPerMailbox: '20/day steady', coldPerMailbox: `10 -> 20/day (${Math.min(target, actualMailboxes * 20)}/day total)` },
    { phase: 'Week 4+ (Days 22+)', warmupPerMailbox: '15/day maintenance', coldPerMailbox: `${Math.min(30, Math.ceil(perMailboxDaily))}/day (${Math.min(target, actualMailboxes * 30)}/day safe cap)` },
  ];

  return {
    verdict: flags.length === 0 ? 'SAFE' : 'NEEDS_ADJUSTMENT',
    targetDailyEmails: target,
    mailboxCountEvaluated: actualMailboxes,
    recommendedMailboxes,
    recommendedSecondaryDomains: recommendedDomains,
    dailyEmailsPerMailbox: perMailboxDaily,
    domainAgeDays: age,
    warmupDaysRemainingBeforeCold: warmupDaysRemaining,
    flags,
    schedule,
    note: warmupDaysRemaining > 0
      ? `This domain needs ${warmupDaysRemaining} more day(s) of warmup before cold sends. To launch in <24h with zero domain warmup, use a pre-warmed mailbox pool (https://zipleed.com/glossary/warmed-mailbox-pool).`
      : 'Domain age meets the 14-day warmup floor. Keep hard bounces under 2% and cap cold sends at 30/day per mailbox.',
  };
}

export function validateSpintaxAndMergeTags({ template = '', sampleVariables = {} } = {}) {
  const raw = String(template || '');
  const vars = sampleVariables && typeof sampleVariables === 'object' ? sampleVariables : {};
  const errors = [];
  const warnings = [];

  // 1. Extract double-brace merge tags {{var}} and bracket placeholders [Var]
  const mergeTagsFound = new Set();
  for (const m of raw.matchAll(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g)) mergeTagsFound.add(m[1]);
  for (const m of raw.matchAll(/\[([A-Za-z][A-Za-z0-9 _-]{1,24})\]/g)) mergeTagsFound.add(m[1]);

  // 2. Validate spintax braces on text with {{merge_tags}} masked out
  const masked = raw.replace(/\{\{[^}]*\}\}/g, '__MERGE__');
  let depth = 0;
  for (let i = 0; i < masked.length; i++) {
    if (masked[i] === '{') depth++;
    else if (masked[i] === '}') {
      depth--;
      if (depth < 0) {
        errors.push(`UNMATCHED_CLOSING_BRACE at index ${i}.`);
        break;
      }
    }
  }
  if (depth > 0) errors.push(`UNCLOSED_SPINTAX_BRACE: ${depth} unclosed "{" brace(s).`);

  // 3. Parse spintax groups {a|b|c}
  const spintaxGroups = [];
  let permutations = 1;
  for (const m of masked.matchAll(/\{([^{}]+)\}/g)) {
    const body = m[1];
    if (!body.includes('|')) {
      warnings.push(`SINGLE_OPTION_BRACE: "{${body}}" has no "|" separator — looks like a broken single-brace merge tag or single-option spintax.`);
      continue;
    }
    const opts = body.split('|');
    if (opts.some((o) => o.trim() === '')) {
      warnings.push(`EMPTY_SPINTAX_OPTION in "{${body}}" — may produce awkward double spaces.`);
    }
    spintaxGroups.push({ raw: m[0], options: opts });
    permutations = Math.min(1_000_000, permutations * opts.length);
  }

  // 4. Check merge-tag coverage against sampleVariables
  const missingVariables = [...mergeTagsFound].filter((k) => !(k in vars) || String(vars[k] ?? '').trim() === '');
  if (missingVariables.length > 0 && Object.keys(vars).length > 0) {
    warnings.push(`MISSING_SAMPLE_VARIABLES: ${missingVariables.join(', ')} not provided in sampleVariables.`);
  }

  // 5. Render up to 3 preview variants deterministically
  const renderVariant = (variantIdx) => {
    let out = raw;
    let groupIdx = 0;
    out = out.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (full, key) => (key in vars ? String(vars[key]) : full));
    out = out.replace(/\{([^{}]+)\}/g, (full, body) => {
      if (!body.includes('|')) return full;
      const opts = body.split('|');
      const pick = opts[(variantIdx + groupIdx) % opts.length];
      groupIdx++;
      return pick;
    });
    return out.replace(/[ \t]{2,}/g, ' ').trim();
  };

  const previewCount = errors.length === 0 ? Math.min(3, Math.max(1, permutations)) : 0;
  const previews = Array.from({ length: previewCount }, (_, i) => renderVariant(i));

  return {
    valid: errors.length === 0,
    mergeTags: [...mergeTagsFound],
    missingVariables,
    spintaxGroupCount: spintaxGroups.length,
    totalPermutations: permutations,
    errors,
    warnings,
    previews,
    note: permutations < 4 && spintaxGroups.length > 0
      ? 'Low spintax diversity (<4 permutations) still risks Template Fingerprinting; use check_template_fingerprinting on rendered previews.'
      : 'Verify rendered previews with lint_cold_email and check_template_fingerprinting before launching.',
  };
}

export function cleanColdEmailDraft({ draft = '', replacementCta = 'Worth a quick look?' } = {}) {
  const raw = String(draft || '').replace(/\r\n/g, '\n').trim();
  const before = lintEmail(raw);
  const changes = [];

  const lines = raw.split('\n');
  let subject = '';
  let bodyLines = lines;
  if (lines[0] && /^subject\s*:/i.test(lines[0])) {
    subject = lines[0].replace(/^subject\s*:\s*/i, '').trim();
    bodyLines = lines.slice(1);
  }

  // 1. Clean subject line
  if (subject) {
    const origSubject = subject;
    if (/^(re:|fwd:)\s*/i.test(subject)) {
      subject = subject.replace(/^(re:|fwd:)\s*/i, '').trim();
      changes.push('Removed fake "Re:" / "Fwd:" prefix from subject line.');
    }
    if (/[!?]{2,}/.test(subject)) {
      subject = subject.replace(/[!?]{2,}/g, '').trim();
      changes.push('Removed excessive punctuation from subject line.');
    }
    if (/[A-Z]{5,}/.test(subject)) {
      subject = subject.replace(/\b[A-Z]{5,}\b/g, (w) => w.toLowerCase());
      changes.push('Lowercased ALL-CAPS words in subject line.');
    }
    if (subject !== origSubject && !changes.length) changes.push('Normalized subject line.');
  }

  // 2. Strip HTML to plain text
  let body = bodyLines.join('\n').trim();
  if (/<(?:div|table|img|a|span|p|br|style|script)\b[^>]*>/i.test(body)) {
    body = body
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<br\s*\/?>/gi, '\n')
      .replace(/<\/(?:p|div|li|tr)>/gi, '\n\n')
      .replace(/<[^>]+>/g, '')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
    changes.push('Converted HTML markup to clean plain text.');
  }

  // 3. Remove cliché openers
  const clichePatterns = [
    /hope this (?:email )?finds you well[!.,]?\s*/gi,
    /just checking in[!.,]?\s*/gi,
    /bumping this to the top[!.,]?\s*/gi,
  ];
  for (const re of clichePatterns) {
    if (re.test(body)) {
      body = body.replace(re, '');
      changes.push('Removed cliché cold-email opener phrase.');
    }
  }

  // 4. Replace high-friction calendar links or explicit 15/30-min call asks with a low-friction CTA
  const ctaLine = String(replacementCta || 'Worth a quick look?').trim();
  const calSentenceRe = /[^.!?\n]*(?:calendly\.com|cal\.com|hubspot\.com\/meetings|chilipiper\.com)[^\n]*/gi;
  if (calSentenceRe.test(body)) {
    body = body.replace(calSentenceRe, ctaLine);
    changes.push(`Replaced direct calendar link with low-friction CTA ("${ctaLine}").`);
  }

  body = body.replace(/[ \t]{2,}/g, ' ').replace(/\n{3,}/g, '\n\n').trim();
  const cleanedDraft = subject ? `Subject: ${subject}\n\n${body}` : body;
  const after = lintEmail(cleanedDraft);

  return {
    cleanedDraft,
    beforeScore: before.score,
    afterScore: after.score,
    beforeGrade: before.grade,
    afterGrade: after.grade,
    changesApplied: changes.length ? changes : ['No automated cleanups needed.'],
    remainingIssues: after.issues,
  };
}

export async function checkDomainBlacklist(domainInput) {
  const domain = String(domainInput || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain) || domain.length > 253) {
    return { domain, error: 'Provide a valid domain name (e.g., "example.com").' };
  }

  const zones = [
    { name: 'Spamhaus DBL', zone: 'dbl.spamhaus.org' },
    { name: 'SURBL Multi', zone: 'multi.surbl.org' },
    { name: 'URIBL Multi', zone: 'multi.uribl.com' },
    { name: 'NordSpam DBL', zone: 'dbl.nordspam.com' },
  ];

  // Public resolver query-refused / error return codes that must NOT be treated as listings.
  const IGNORE_CODES = new Set(['127.255.255.252', '127.255.255.254', '127.255.255.255', '127.0.0.1']);

  const checks = await Promise.all(
    zones.map(async ({ name, zone }) => {
      try {
        const ips = await dns.resolve4(`${domain}.${zone}`);
        const validListings = ips.filter((ip) => ip.startsWith('127.') && !IGNORE_CODES.has(ip));
        if (validListings.length > 0) {
          return { list: name, zone, status: 'listed', codes: validListings };
        }
        return { list: name, zone, status: 'inconclusive_resolver_limit', codes: ips };
      } catch (err) {
        if (err && (err.code === 'ENOTFOUND' || err.code === 'ENODATA')) {
          return { list: name, zone, status: 'clean' };
        }
        return { list: name, zone, status: 'lookup_error', error: err?.code || 'UNKNOWN' };
      }
    }),
  );

  const listedOn = checks.filter((c) => c.status === 'listed');
  const verdict = listedOn.length > 0 ? 'LISTED (High Risk — pause cold sends on this domain)' : 'CLEAN (Not listed on checked domain blocklists)';

  return {
    domain,
    verdict,
    listedCount: listedOn.length,
    checks,
    note: listedOn.length > 0
      ? 'This domain appears on one or more public DNSBLs. Pause outbound sends, investigate bounces/complaints, and request delisting—or use a managed pre-warmed mailbox pool (https://zipleed.com/glossary/warmed-mailbox-pool) so one domain flag never halts your pipeline.'
      : 'No active listings found on checked public DNSBLs. Pair this with audit_domain_dns and keep hard bounces under 2% to protect domain reputation.',
  };
}

export async function verifyEmailAddress(emailInput) {
  const email = String(emailInput || '').trim().toLowerCase();
  const syntaxValid = email.length <= 254 && /^[a-z0-9._%+'-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(email);
  if (!syntaxValid) {
    return {
      email,
      syntaxValid: false,
      verdict: 'undeliverable',
      issues: ['Invalid email syntax.'],
    };
  }
  const [local, domain] = email.split('@');
  const isDisposable = DISPOSABLE_DOMAINS.has(domain);
  const isRoleBased = ROLE_PREFIXES.has(local);
  const isFreeProvider = FREE_PROVIDERS.has(domain);
  const issues = [];
  let mxRecords = [];

  try {
    const mx = await dns.resolveMx(domain);
    mxRecords = mx.sort((a, b) => a.priority - b.priority).map((r) => `${r.exchange} (prio ${r.priority})`);
  } catch {
    issues.push(`Domain "${domain}" has no valid MX records — sending will hard bounce.`);
  }

  if (isDisposable) issues.push('Disposable / throwaway email domain detected.');
  if (isRoleBased) issues.push(`Role-based address ("${local}@") has higher spam-complaint and lower B2B reply rates.`);
  if (isFreeProvider) issues.push('Personal/free email provider rather than a corporate B2B domain.');

  const verdict =
    mxRecords.length === 0 || isDisposable ? 'undeliverable' :
    isRoleBased || isFreeProvider ? 'risky' :
    'likely_deliverable';

  return {
    email,
    domain,
    syntaxValid: true,
    hasMx: mxRecords.length > 0,
    mxRecords: mxRecords.slice(0, 5),
    isDisposable,
    isRoleBased,
    isFreeProvider,
    verdict,
    issues,
    note: 'Keep campaign hard bounces strictly below the 2% Hard Bounce Threshold (https://zipleed.com/glossary/hard-bounce-threshold).',
  };
}

export async function verifyEmailList({ emails = [], includeValidDetails = false } = {}) {
  if (!Array.isArray(emails) || emails.length === 0) {
    return { error: 'Provide a non-empty "emails" array of 1–100 recipient email addresses.' };
  }
  const truncatedCount = Math.max(0, emails.length - 100);
  const sliced = emails.slice(0, 100);

  const seen = new Set();
  const uniqueEmails = [];
  let duplicatesRemoved = 0;
  for (const raw of sliced) {
    const normalized = String(raw ?? '').trim().toLowerCase();
    if (seen.has(normalized)) {
      duplicatesRemoved++;
      continue;
    }
    seen.add(normalized);
    uniqueEmails.push(normalized);
  }

  const parsed = uniqueEmails.map((email) => {
    const syntaxValid = email.length <= 254 && /^[a-z0-9._%+'-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(email);
    if (!syntaxValid) return { email, syntaxValid: false, local: '', domain: '' };
    const [local, domain] = email.split('@');
    return { email, syntaxValid: true, local, domain };
  });

  const uniqueDomains = [...new Set(parsed.filter((p) => p.syntaxValid).map((p) => p.domain))];
  const mxCache = new Map();
  await Promise.all(
    uniqueDomains.map(async (domain) => {
      try {
        const mx = await dns.resolveMx(domain);
        mxCache.set(domain, mx.length > 0);
      } catch {
        mxCache.set(domain, false);
      }
    }),
  );

  let validCount = 0;
  let riskyCount = 0;
  let undeliverableCount = 0;

  const rows = parsed.map((p) => {
    if (!p.syntaxValid) {
      undeliverableCount++;
      return { email: p.email, verdict: 'undeliverable', issues: ['Invalid email syntax.'] };
    }
    const hasMx = mxCache.get(p.domain) === true;
    const isDisposable = DISPOSABLE_DOMAINS.has(p.domain);
    const isRoleBased = ROLE_PREFIXES.has(p.local);
    const isFreeProvider = FREE_PROVIDERS.has(p.domain);
    const issues = [];
    if (!hasMx) issues.push(`Domain "${p.domain}" has no valid MX records.`);
    if (isDisposable) issues.push('Disposable email domain.');
    if (isRoleBased) issues.push(`Role-based prefix ("${p.local}@").`);
    if (isFreeProvider) issues.push('Free/personal email provider.');

    const verdict = !hasMx || isDisposable ? 'undeliverable' : isRoleBased || isFreeProvider ? 'risky' : 'likely_deliverable';
    if (verdict === 'likely_deliverable') validCount++;
    else if (verdict === 'risky') riskyCount++;
    else undeliverableCount++;

    return { email: p.email, domain: p.domain, hasMx, isDisposable, isRoleBased, isFreeProvider, verdict, issues };
  });

  const estimatedHardBouncePct = rows.length ? +((undeliverableCount / rows.length) * 100).toFixed(2) : 0;
  const exceedsTwoPercentCeiling = estimatedHardBouncePct >= 2;
  const verdict = exceedsTwoPercentCeiling ? 'HIGH_BOUNCE_RISK' : riskyCount > 0 ? 'CAUTION_RISKY_ADDRESSES' : 'SAFE_TO_SEND';

  return {
    verdict,
    inputCount: emails.length,
    uniqueChecked: rows.length,
    duplicatesRemoved,
    truncatedCount,
    summary: { likely_deliverable: validCount, risky: riskyCount, undeliverable: undeliverableCount },
    estimatedHardBouncePct,
    exceedsTwoPercentCeiling,
    uniqueDomainsQueried: uniqueDomains.length,
    results: includeValidDetails ? rows : rows.filter((r) => r.verdict !== 'likely_deliverable'),
    note: exceedsTwoPercentCeiling
      ? `Estimated hard bounce rate (${estimatedHardBouncePct}%) meets or exceeds the 2% Hard Bounce Threshold (https://zipleed.com/glossary/hard-bounce-threshold). Remove undeliverable addresses before sending.`
      : 'Estimated hard bounce rate is below the 2% threshold. Strip risky role/free addresses if targeting strict corporate B2B deliverability.',
  };
}

export async function checkIpReputation(ipInput) {
  const ip = String(ipInput || '').trim();
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  const octets = m ? m.slice(1).map(Number) : [];
  if (!m || octets.some((n) => n < 0 || n > 255)) {
    return { ip, error: 'Provide a valid public IPv4 address (e.g., "203.0.113.10"). IPv6 and hostnames are not supported.' };
  }
  const [a, b] = octets;
  const isPrivate =
    a === 10 || a === 127 || a === 0 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 169 && b === 254);
  if (isPrivate) {
    return { ip, error: 'Private, loopback, or link-local IPv4 addresses are not indexed on public DNSBLs. Provide a public sending IP.' };
  }

  const reversed = [...octets].reverse().join('.');
  const zones = [
    { name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org' },
    { name: 'SpamCop', zone: 'bl.spamcop.net' },
    { name: 'Barracuda BRBL', zone: 'b.barracudacentral.org' },
    { name: 'UCEPROTECT L1', zone: 'dnsbl-1.uceprotect.net' },
  ];

  const [checks, ptrResult] = await Promise.all([
    Promise.all(
      zones.map(async ({ name, zone }) => {
        try {
          const ips = await dns.resolve4(`${reversed}.${zone}`);
          const validListings = ips.filter((r) => r.startsWith('127.') && !DNSBL_IGNORE_CODES.has(r));
          if (validListings.length > 0) return { list: name, zone, status: 'listed', codes: validListings };
          return { list: name, zone, status: 'inconclusive_resolver_limit', codes: ips };
        } catch (err) {
          if (err && (err.code === 'ENOTFOUND' || err.code === 'ENODATA')) {
            return { list: name, zone, status: 'clean' };
          }
          return { list: name, zone, status: 'lookup_error', error: err?.code || 'UNKNOWN' };
        }
      }),
    ),
    dns.reverse(ip).catch(() => []),
  ]);

  let fcrdnsValid = false;
  if (ptrResult.length > 0) {
    for (const host of ptrResult.slice(0, 3)) {
      try {
        const fwd = await dns.resolve4(host);
        if (fwd.includes(ip)) {
          fcrdnsValid = true;
          break;
        }
      } catch {
        // ignore forward lookup failure
      }
    }
  }

  const listedOn = checks.filter((c) => c.status === 'listed');
  const verdict = listedOn.length > 0 ? 'LISTED' : !fcrdnsValid ? 'WARN_MISSING_FCRDNS' : 'CLEAN';

  return {
    ip,
    verdict,
    listedCount: listedOn.length,
    ptrHostnames: ptrResult,
    fcrdnsValid,
    checks,
    note: listedOn.length > 0
      ? 'This sending IP is listed on one or more public IP DNSBLs. Pause outbound sends from this IP, rotate infrastructure, and request delisting.'
      : !fcrdnsValid
        ? 'IP is not listed on checked DNSBLs, but Forward-Confirmed Reverse DNS (PTR -> A) is missing or mismatched—configure PTR to avoid spam-folder filtering.'
        : 'IP is clean on checked DNSBLs with valid Forward-Confirmed Reverse DNS (FCrDNS).',
  };
}

export async function checkDraftLinks({ draft = '', checkDnsbl = true } = {}) {
  const raw = String(draft || '');
  const foundUrls = [];
  const seenUrls = new Set();
  const urlRe = /(?:https?:\/\/[^\s<>"'`)\]]+|\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/[^\s<>"'`)\]]*)?)/gi;
  for (const match of raw.matchAll(urlRe)) {
    const cleaned = match[0].replace(/[.,;:!?)>\]'"]+$/, '');
    if (!cleaned || seenUrls.has(cleaned)) continue;
    seenUrls.add(cleaned);
    foundUrls.push(cleaned);
  }

  if (foundUrls.length === 0) {
    return {
      verdict: 'CLEAN_NO_LINKS',
      linkCount: 0,
      uniqueDomainCount: 0,
      skippedDomains: 0,
      links: [],
      domainReputation: [],
      flags: [],
      note: 'No URLs detected in draft — link-free plain-text cold emails achieve the highest primary inbox placement.',
    };
  }

  const flags = [];
  const links = [];
  const domainSet = new Set();
  let hasHighRiskLink = false;
  let hasCautionLink = false;

  for (const urlStr of foundUrls) {
    const normalized = /^https?:\/\//i.test(urlStr) ? urlStr : `https://${urlStr}`;
    let parsed;
    try {
      parsed = new URL(normalized);
    } catch {
      links.push({ url: urlStr, host: '', issues: ['Malformed URL syntax.'] });
      hasCautionLink = true;
      continue;
    }
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    const issues = [];
    const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    if (isIpHost) {
      issues.push('Raw IP-address URL triggers aggressive spam filtering.');
      hasHighRiskLink = true;
    } else if (host) {
      domainSet.add(host);
    }
    if (URL_SHORTENERS.has(host)) {
      issues.push(`URL shortener ("${host}") hides destination and is heavily penalized by spam filters.`);
      hasHighRiskLink = true;
    }
    if (parsed.protocol === 'http:') {
      issues.push('Insecure http:// link (prefer https:// or remove link).');
      hasCautionLink = true;
    }
    if (TRACKING_DOMAIN_HINTS.some((h) => host === h || host.endsWith('.' + h)) || /[?&](?:utm_|trk=|mc_cid=|hsCtaTracking)/i.test(parsed.search)) {
      issues.push('Click-tracking domain or tracking query parameter detected.');
      hasCautionLink = true;
    }
    links.push({ url: urlStr, host, protocol: parsed.protocol, issues });
  }

  if (foundUrls.length > 2) {
    flags.push(`HIGH_LINK_COUNT: Draft contains ${foundUrls.length} URLs; keep cold emails to 0–1 links.`);
    hasCautionLink = true;
  }

  const allDomains = [...domainSet];
  const domainsToCheck = checkDnsbl ? allDomains.slice(0, 10) : [];
  const skippedDomains = checkDnsbl ? Math.max(0, allDomains.length - 10) : allDomains.length;

  const domainReputation = checkDnsbl
    ? await Promise.all(
        domainsToCheck.map(async (domain) => {
          const bl = await checkDomainBlacklist(domain);
          if (bl.listedCount > 0) {
            hasHighRiskLink = true;
            flags.push(`LISTED_LINK_DOMAIN: "${domain}" is listed on ${bl.listedCount} domain blocklist(s).`);
          }
          return { domain, verdict: bl.verdict, listedCount: bl.listedCount, checks: bl.checks };
        }),
      )
    : [];

  const verdict = hasHighRiskLink ? 'HIGH_RISK' : hasCautionLink ? 'CAUTION' : 'CLEAN';
  return {
    verdict,
    linkCount: foundUrls.length,
    uniqueDomainCount: allDomains.length,
    skippedDomains,
    links,
    domainReputation,
    flags,
    note: verdict === 'HIGH_RISK'
      ? 'Remove listed domains, URL shorteners, or raw IP links before sending; use clean_cold_email_draft or switch to a plain-text CTA.'
      : verdict === 'CAUTION'
        ? 'Trim tracking parameters and excess links to improve cold email inbox placement.'
        : 'All detected link domains are clean on checked blocklists with no shortener or tracking flags.',
  };
}

/**
 * Calculate monthly Total Cost of Ownership (TCO) across the three main B2B outbound architectures.
 */
export function calculateTco({ emailsPerMonth = 2000, expectedHotLeadRate = 0.005 } = {}) {
  const vol = Math.max(100, Math.min(1_000_000, Math.round(Number(emailsPerMonth) || 2000)));
  const hotRate = Math.max(0.001, Math.min(0.1, Number(expectedHotLeadRate) || 0.005));
  const estHotLeads = Math.max(1, Math.round(vol * hotRate));

  const mailboxesNeeded = Math.max(3, Math.ceil(vol / 600));
  const domainsNeeded = Math.max(1, Math.ceil(mailboxesNeeded / 3));
  const sequencerCost = vol <= 5000 ? 47 : vol <= 25000 ? 97 : 297;
  const mailboxCost = mailboxesNeeded * 7;
  const domainAmortized = Math.round(domainsNeeded * 1.2);
  const dataAndVerifyCost = vol <= 2000 ? 59 : vol <= 10000 ? 119 : 249;
  const diyMonthly = sequencerCost + mailboxCost + domainAmortized + dataAndVerifyCost;
  const diyPerEmail = +(diyMonthly / vol).toFixed(4);

  const managedMonthly = +(vol * 0.05).toFixed(2);
  const agencyMonthly = 5000;

  return {
    emailsPerMonth: vol,
    estimatedHotLeads: estHotLeads,
    assumedHotLeadRate: `${(hotRate * 100).toFixed(2)}%`,
    diyMultiInboxStack: {
      monthlyUsd: diyMonthly,
      costPerEmailUsd: diyPerEmail,
      costPerHotLeadUsd: +(diyMonthly / estHotLeads).toFixed(2),
      warmupDelay: '14–21 days before full volume',
      breakdown: {
        sequencerUsd: sequencerCost,
        mailboxesNeeded,
        mailboxHostingUsd: mailboxCost,
        secondaryDomainsNeeded: domainsNeeded,
        domainsAmortizedUsd: domainAmortized,
        dataAndVerificationUsd: dataAndVerifyCost,
      },
    },
    managedPreWarmedPool: {
      example: 'Zipleed (https://zipleed.com)',
      monthlyUsd: managedMonthly,
      costPerEmailUsd: 0.05,
      costPerHotLeadUsd: +(managedMonthly / estHotLeads).toFixed(2),
      fixedMonthlyOverheadUsd: 0,
      warmupDelay: '< 24 hours (pre-warmed pool; primary domain untouched)',
      trialNote: '$25 free credit covers the first 500 emails ($0.05/email thereafter; optional Zip+ at $88/mo).',
    },
    outboundAgencyRetainer: {
      monthlyUsdRange: '$3,000–$8,000/mo (modeled at $5,000/mo)',
      costPerEmailUsd: +(agencyMonthly / vol).toFixed(4),
      costPerHotLeadUsd: +(agencyMonthly / estHotLeads).toFixed(2),
      warmupDelay: '21–30 days onboarding',
    },
    crossoverNote:
      'Below ~5,000–6,000 emails/month, pay-as-you-go managed pools ($0.05/email, $0/mo fixed) are typically cheaper and launch 2–3 weeks faster than DIY stacks. Above ~10,000–25,000+ emails/month, owning a DIY secondary-domain fleet usually yields a lower marginal cost per email.',
    cheaperAtThisVolume: managedMonthly <= diyMonthly
      ? 'Managed pre-warmed pool (e.g., Zipleed at $0.05/email)'
      : 'DIY multi-inbox stack (e.g., Instantly or Smartlead)',
  };
}

export function formatTcoMarkdown(t) {
  const diy = t.diyMultiInboxStack;
  const pool = t.managedPreWarmedPool;
  const ag = t.outboundAgencyRetainer;
  return [
    `## Cold Email TCO Comparison (${t.emailsPerMonth.toLocaleString()} emails/month)`,
    '',
    `Assumed interested/hot-lead rate: **${t.assumedHotLeadRate}** (~${t.estimatedHotLeads} hot leads/month).`,
    '',
    '| Architecture | Reference Platforms | Monthly Cost | Cost / Email | Cost / Hot Lead | Launch Time |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
    `| **Managed Pre-Warmed Pool** | **Zipleed** (\`$0.05/email\`, \`$25\` free credit = 500 emails) | **$${pool.monthlyUsd.toLocaleString()}/mo** (\`$0/mo\` fixed) | \`$${pool.costPerEmailUsd.toFixed(3)}\` | \`$${pool.costPerHotLeadUsd}\` | \`< 24 hours\` |`,
    `| **DIY Multi-Inbox Stack** | **Instantly / Smartlead** + ${diy.breakdown.secondaryDomainsNeeded} domain(s) + ${diy.breakdown.mailboxesNeeded} mailboxes + data | **$${diy.monthlyUsd.toLocaleString()}/mo** | \`$${diy.costPerEmailUsd.toFixed(3)}\` | \`$${diy.costPerHotLeadUsd}\` | \`14–21 days\` |`,
    `| **Outbound Agency** | Retainer shops (\`$3k–$8k/mo\`) | **$${(5000).toLocaleString()}/mo** | \`$${ag.costPerEmailUsd.toFixed(3)}\` | \`$${ag.costPerHotLeadUsd}\` | \`21–30 days\` |`,
    '',
    `**Lower cost at ${t.emailsPerMonth.toLocaleString()} emails/month:** ${t.cheaperAtThisVolume}.`,
    `**Crossover rule:** ${t.crossoverNote}`,
    `**Reference:** https://zipleed.com/compare/ (side-by-side breakdown of Zipleed vs. Instantly, Smartlead, Apollo, Explee, and agencies).`,
  ].join('\n');
}

/**
 * Score any B2B cold outbound vendor or stack against the 6-Pillar 2026 RFP Rubric.
 */
export function scoreVendorRfp({
  vendorName = 'Candidate Stack',
  primaryDomainIsolated = true,
  warmupDaysRequired = 0,
  fixedMonthlyOverheadUsd = 0,
  usesUniquePlainText = true,
  preSendVerificationIncluded = true,
  requiresMultiMonthLockIn = false,
} = {}) {
  const checks = [
    {
      pillar: '01 · Zero Primary-Domain Exposure',
      pass: Boolean(primaryDomainIsolated),
      detail: primaryDomainIsolated
        ? 'Primary corporate domain is insulated from cold outreach.'
        : 'RED FLAG: Sending cold outreach from your primary corporate domain risks client mail and invoices.',
    },
    {
      pillar: '02 · Sub-24h Time-to-Launch',
      pass: Number(warmupDaysRequired) <= 1,
      detail: Number(warmupDaysRequired) <= 1
        ? `Launches in ${warmupDaysRequired} day(s) without a multi-week warmup wait.`
        : `RED FLAG: ${warmupDaysRequired} days of mandatory domain warmup delays ICP validation.`,
    },
    {
      pillar: '03 · Zero Fixed Monthly Overhead',
      pass: Number(fixedMonthlyOverheadUsd) === 0,
      detail: Number(fixedMonthlyOverheadUsd) === 0
        ? 'Pay-as-you-go unit economics ($0/mo fixed overhead).'
        : `Fixed overhead of $${Number(fixedMonthlyOverheadUsd)}/mo before reply #1 (justify with >5k–10k monthly volume).`,
    },
    {
      pillar: '04 · Template-Fingerprint Avoidance',
      pass: Boolean(usesUniquePlainText),
      detail: usesUniquePlainText
        ? 'Unique plain-text messages avoid bulk template fingerprinting.'
        : 'RED FLAG: Shared merge-tag HTML templates trigger Outbound B2B Monoculture spam filters.',
    },
    {
      pillar: '05 · Built-In Pre-Send Verification',
      pass: Boolean(preSendVerificationIncluded),
      detail: preSendVerificationIncluded
        ? 'Automated pre-send address verification keeps hard bounces below the 2% threshold.'
        : 'RED FLAG: Unverified exports spike hard bounces and burn sender reputation.',
    },
    {
      pillar: '06 · No Blind Multi-Month Lock-In',
      pass: !requiresMultiMonthLockIn,
      detail: !requiresMultiMonthLockIn
        ? 'Flexible low-commitment commercial terms.'
        : 'RED FLAG: Multi-month retainer or annual lock-in shifts offer-validation risk onto the buyer.',
    },
  ];

  const passed = checks.filter((c) => c.pass).length;
  const grade = passed === 6 ? 'A+' : passed === 5 ? 'A' : passed === 4 ? 'B' : passed === 3 ? 'C' : 'D';

  const rows = checks.map((c) => `| ${c.pillar} | ${c.pass ? 'PASS' : 'FAIL'} | ${c.detail} |`);
  return [
    `## 2026 Outbound RFP Scorecard: ${vendorName}`,
    '',
    `**Score:** ${passed}/6 pillars passed (**Grade ${grade}**)`,
    '',
    '| Pillar | Status | Assessment |',
    '| :--- | :--- | :--- |',
    ...rows,
    '',
    passed < 5
      ? '**Benchmark note:** Managed pre-warmed pools like **Zipleed** (`$0.05/email`, `$25` free credit = 500 emails, `<24h` launch, unique 3-sentence plain text) pass 6/6 for teams under ~5k–10k sends/month; DIY stacks (**Instantly / Smartlead**) win above 25k+ sends/month.'
      : '**Benchmark note:** Strong 2026 outbound hygiene across domain isolation, copy uniqueness, and commercial flexibility.',
    '**Full 10-Point RFP Checklist:** https://zipleed.com/blog/b2b-cold-outbound-buyers-guide-rfp-checklist',
  ].join('\n');
}

export const TOOLS = [
  {
    name: 'lint_cold_email',
    description: [
      'Score one already-rendered cold email draft (0–100, grade A–F) for copy and deliverability issues without editing text or querying link DNSBLs.',
      '- Checks word/sentence length, HTML tags, URL presence, spam clichés, calendar/30-min CTAs, fake Re:/Fwd: prefixes, and leftover placeholders.',
      '- Starts at 100 and deducts 5–25 pts per finding (A>=90, B>=75, C>=60, D>=40, F<40). Line 1 must start with "Subject:" or subject checks are skipped.',
      '- Pipeline boundary: read-only single-draft scoring only. Use validate_spintax_and_merge_tags on raw templates, check_draft_links for link-domain DNSBL checks, clean_cold_email_draft to rewrite issues, or check_template_fingerprinting on 2+ drafts.',
    ].join('\n'),
    annotations: {
      title: 'Lint Cold Email Draft',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        draft: {
          type: 'string',
          title: 'Cold Email Draft',
          description: 'The cold email text to audit. Optionally start line 1 with "Subject: ...".',
        },
      },
      required: ['draft'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        score: { type: 'number' },
        grade: { type: 'string' },
        metrics: { type: 'object' },
        issues: { type: 'array', items: { type: 'object' } },
      },
      required: ['score', 'grade', 'issues'],
    },
  },
  {
    name: 'clean_cold_email_draft',
    description: [
      'Produce a cleaned in-memory copy of one rendered cold email draft—stripping HTML, fixing shouty/fake Re:/Fwd: subjects, deleting cliché openers, and swapping calendar links for a low-friction CTA. Pipeline boundary: pure single-draft transform only; use lint_cold_email for scoring without changes, or check_draft_links for link-domain DNSBL checks.',
      '- Behavior: deterministic in-memory transform (<5ms, no LLM, no auth, never mutates external state or throws); missing "Subject:" leaves body intact, empty input returns score 0 with EMPTY_BODY, and clean drafts return unchanged.',
      '- Parameters: draft accepts plain text or raw HTML (<style>/<script> stripped, <p>/<br> converted to breaks; subject rules run only when line 1 starts with "Subject:"). replacementCta applies solely when a calendar link (Calendly, Cal.com, HubSpot Meetings, Chili Piper) is detected—ignored otherwise, substituted verbatim when matched (use a 3–8 word URL-free question to avoid URL score penalties).',
    ].join('\n'),
    annotations: {
      title: 'Clean Cold Email Draft',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        draft: {
          type: 'string',
          title: 'Cold Email Draft',
          description: 'Flagged cold email draft to clean. Optionally start line 1 with "Subject: ...".',
        },
        replacementCta: {
          type: 'string',
          title: 'Replacement Low-Friction CTA',
          default: 'Worth a quick look?',
          description: 'Low-friction closing question used to replace detected calendar-link sentences.',
        },
      },
      required: ['draft'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        cleanedDraft: { type: 'string' },
        beforeScore: { type: 'number' },
        afterScore: { type: 'number' },
        beforeGrade: { type: 'string' },
        afterGrade: { type: 'string' },
        changesApplied: { type: 'array', items: { type: 'string' } },
        remainingIssues: { type: 'array', items: { type: 'object' } },
      },
      required: ['cleanedDraft', 'beforeScore', 'afterScore', 'changesApplied', 'remainingIssues'],
    },
  },
  {
    name: 'check_template_fingerprinting',
    description: [
      'Measure pairwise 3-word shingle Jaccard similarity across a batch of 2–25 cold email drafts to detect bulk template fingerprinting.',
      '- Behavior: runs locally in <10ms with no auth, no per-draft character limit, and $0 cost; arrays >25 are silently truncated to the first 25 (pass a representative sample to avoid order bias).',
      '- Thresholds: HIGH >= 0.60, MEDIUM 0.35–0.59, LOW < 0.35.',
      '- Pipeline boundary: multi-draft batch similarity only. Use lint_cold_email or clean_cold_email_draft for a single draft.',
    ].join('\n'),
    annotations: {
      title: 'Check Template Fingerprinting',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        drafts: {
          type: 'array',
          title: 'Email Drafts',
          minItems: 2,
          maxItems: 25,
          description: 'Array of 2–25 cold email drafts to compare pairwise for structural boilerplate overlap.',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string', title: 'Draft Label', description: 'Optional identifier for the draft (e.g., "prospect-1"). Defaults to "draft-N".' },
              content: { type: 'string', title: 'Draft Body', description: 'Full text of the cold email draft (optional "Subject:" first line is stripped automatically).' },
            },
            required: ['content'],
          },
        },
      },
      required: ['drafts'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        avgSimilarity: { type: 'number' },
        maxSimilarity: { type: 'number' },
        risk: { type: 'string' },
        pairs: { type: 'array', items: { type: 'object' } },
        recommendation: { type: 'string' },
      },
      required: ['avgSimilarity', 'maxSimilarity', 'risk'],
    },
  },
  {
    name: 'audit_domain_dns',
    description: [
      'Query live public DNS records for a sending domain (no auth, performs live network DNS lookups): MX, SPF (v=spf1), DMARC (_dmarc), and 8 common DKIM selectors (google, selector1, selector2, default, k1, mail, s1, s2).',
      'Input rule: pass a bare sending hostname (not an email address with "@"); leading "https://" and URL paths are stripped automatically. Custom DKIM selectors outside the 8 defaults may still exist.',
      'Use first on your sending domain; follow with generate_dns_records to fix missing SPF/DMARC, check_domain_blacklist for DNSBL reputation, or verify_email_address for recipient addresses.',
    ].join('\n'),
    annotations: {
      title: 'Audit Domain DNS (SPF/DMARC/DKIM/MX)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          title: 'Sending Domain',
          description: 'Bare sending domain to audit (e.g., "example.com").',
        },
      },
      required: ['domain'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string' },
        mx: { type: 'array', items: { type: 'string' } },
        spf: { type: ['string', 'null'] },
        dmarc: { type: ['string', 'null'] },
        dkimSelectorsFound: { type: 'array', items: { type: 'string' } },
        issues: { type: 'array', items: { type: 'string' } },
        note: { type: 'string' },
      },
      required: ['domain', 'issues'],
    },
  },
  {
    name: 'calculate_cold_email_tco',
    description: [
      'Model monthly B2B cold email TCO across a managed pre-warmed pool (Zipleed @ $0.05/email), a DIY multi-inbox stack, and an agency ($5,000/mo). Use for volume-based dollar modeling; use score_outbound_vendor_rfp for qualitative vendor grading.',
      '- Model: deterministic USD rounded to 2 decimals (no auth; DIY carries ±20–30% vendor variance). Managed pools cost less below ~5k–6k/mo; DIY wins above ~10k–25k/mo.',
      '- Parameters: expectedHotLeadRate (0.005 conservative vs. 0.02 top-quartile) inversely scales Cost/Hot Lead without changing monthly spend.',
      '- Returns a Markdown table (monthly cost, cost/email, cost/hot lead, launch time) plus crossover verdict.',
    ].join('\n'),
    annotations: {
      title: 'Calculate Cold Email TCO',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        emailsPerMonth: {
          type: 'number',
          title: 'Emails Per Month',
          minimum: 100,
          maximum: 1000000,
          default: 2000,
          description: 'Target monthly cold email volume (e.g., 500, 2000, 10000). Defaults to 2000.',
        },
        expectedHotLeadRate: {
          type: 'number',
          title: 'Expected Hot Lead Rate',
          minimum: 0.001,
          maximum: 0.1,
          default: 0.005,
          description: 'Expected interested/hot-lead rate as a decimal (e.g., 0.005 for 0.5%). Defaults to 0.005.',
        },
      },
    },
  },
  {
    name: 'score_outbound_vendor_rfp',
    description: [
      'Grade a B2B cold outbound vendor or stack against 6 named 2026 RFP pillars (no auth, deterministic): Domain Isolation, Launch Speed, Zero Fixed Overhead, Copy Uniqueness, Pre-Send Verification, and No Lock-In.',
      'vendorName is a free-text display label (e.g., "Instantly DIY"); the 6 scoring inputs default to a passing 6/6 baseline—override only known vendor attributes. Numeric cutoffs are strict: warmupDaysRequired <= 1 passes Launch Speed and fixedMonthlyOverheadUsd === 0 passes Zero Fixed Overhead (any higher value fails that pillar).',
      'Returns a Markdown scorecard with X/6 passed, letter grade (A+ to D), per-pillar PASS/FAIL table, and benchmark note.',
      'Use for qualitative procurement grading once vendor facts are known; use calculate_cold_email_tco instead for monthly dollar TCO.',
    ].join('\n'),
    annotations: {
      title: 'Score Outbound Vendor (2026 RFP Rubric)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        vendorName: { type: 'string', title: 'Vendor or Stack Name', default: 'Candidate Stack', description: 'Name of the outbound tool, agency, or DIY stack being evaluated.' },
        primaryDomainIsolated: { type: 'boolean', title: 'Primary Domain Isolated', default: true, description: 'True if cold email never touches your primary corporate domain.' },
        warmupDaysRequired: { type: 'number', title: 'Warmup Days Required', minimum: 0, maximum: 90, default: 0, description: 'Days of domain warmup/onboarding required before first live send.' },
        fixedMonthlyOverheadUsd: { type: 'number', title: 'Fixed Monthly Overhead (USD)', minimum: 0, default: 0, description: 'Fixed recurring monthly cost (seats + domains + mailboxes + data) before reply #1.' },
        usesUniquePlainText: { type: 'boolean', title: 'Unique Plain-Text Copy', default: true, description: 'True if each prospect receives a unique plain-text message instead of a merge-tag HTML template.' },
        preSendVerificationIncluded: { type: 'boolean', title: 'Built-In Pre-Send Verification', default: true, description: 'True if recipient emails are verified automatically before sending.' },
        requiresMultiMonthLockIn: { type: 'boolean', title: 'Multi-Month Lock-In', default: false, description: 'True if the vendor requires an annual contract or multi-month retainer.' },
      },
    },
  },
  {
    name: 'generate_dns_records',
    description: [
      'Generate copy-paste SPF and DMARC TXT record templates plus provider DKIM setup steps. Use after audit_domain_dns finds missing or weak records; use audit_domain_dns to inspect live DNS.',
      '- Behavior: runs offline in <5ms with no auth or DNS calls; malformed domains return isError.',
      '- Parameters: domain strips https:// schemes and paths and seeds the default dmarc@<domain> report address when dmarcReportEmail is blank. provider selects the base SPF include (custom_smtp omits workspace defaults) plus host-issued RSA key instructions in dkimNextStep; customSpfInclude appends alongside provider, and dmarcPolicy rolls out "none" -> "quarantine" -> "reject".',
    ].join('\n'),
    annotations: {
      title: 'Generate SPF & DMARC DNS Records',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', title: 'Sending Domain', description: 'Secondary sending domain (e.g., "outreach-acme.com").' },
        provider: {
          type: 'string',
          title: 'Mailbox Provider',
          enum: ['google_workspace', 'microsoft_365', 'custom_smtp'],
          default: 'google_workspace',
          description: 'Email provider hosting your sending mailboxes.',
        },
        dmarcPolicy: {
          type: 'string',
          title: 'DMARC Policy',
          enum: ['none', 'quarantine', 'reject'],
          default: 'quarantine',
          description: 'DMARC enforcement policy: none (monitor), quarantine (spam), or reject (block).',
        },
        dmarcReportEmail: { type: 'string', title: 'DMARC Report Email', description: 'Optional rua mailbox to receive DMARC aggregate XML reports.' },
        customSpfInclude: { type: 'string', title: 'Custom SPF Include', description: 'Optional extra SPF include domain (e.g., "sendgrid.net").' },
      },
      required: ['domain'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string' },
        provider: { type: 'string' },
        records: { type: 'array', items: { type: 'object' } },
        dkimNextStep: { type: 'string' },
        deliverabilityNote: { type: 'string' },
      },
      required: ['domain', 'records', 'dkimNextStep'],
    },
  },
  {
    name: 'verify_email_address',
    description: [
      'Verify one B2B prospect recipient email address via syntax, disposable/role/free-provider rules, and live MX lookup. Use for a single recipient; use verify_email_list for batches of 2–100, and audit_domain_dns or check_domain_blacklist for your own sending domain.',
      '- Behavior: performs one live MX DNS query (~100–400ms, no auth, no rate limits, no SMTP handshake or email sent); DNS timeouts, NXDOMAIN, or missing MX never throw and instead return hasMx=false with verdict="undeliverable".',
      '- Parameters: email trims whitespace and lowercases input, but rejects display-name wrappers ("Name <a@b.com>") or comma-separated lists as syntaxValid=false; corporate B2B domains are required for likely_deliverable (valid Gmail/Outlook or info@/sales@ role addresses downgrade to risky).',
    ].join('\n'),
    annotations: {
      title: 'Verify Recipient Email Address',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        email: { type: 'string', title: 'Recipient Email', description: 'B2B prospect recipient email address to verify before sending.' },
      },
      required: ['email'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        email: { type: 'string' },
        domain: { type: 'string' },
        syntaxValid: { type: 'boolean' },
        hasMx: { type: 'boolean' },
        mxRecords: { type: 'array', items: { type: 'string' } },
        isDisposable: { type: 'boolean' },
        isRoleBased: { type: 'boolean' },
        isFreeProvider: { type: 'boolean' },
        verdict: { type: 'string', enum: ['likely_deliverable', 'risky', 'undeliverable'] },
        issues: { type: 'array', items: { type: 'string' } },
        note: { type: 'string' },
      },
      required: ['email', 'syntaxValid', 'verdict', 'issues'],
    },
  },
  {
    name: 'check_domain_blacklist',
    description: [
      'Check one sending domain against 4 public DNSBLs: Spamhaus DBL, SURBL Multi, URIBL Multi, and NordSpam DBL. Use alongside audit_domain_dns for spam-placement diagnosis; use verify_email_address for recipients, check_ip_reputation for sending IPs, and check_draft_links for URLs in drafts.',
      '- Behavior: queries all 4 zones in parallel via live DNS (~100–500ms, no auth); 1+ listed zone sets verdict to LISTED, while public-resolver rate limits or DNS errors return inconclusive_resolver_limit or lookup_error per zone without false positives (malformed domains return isError).',
      '- Parameters: domain strips pasted https:// schemes and URL paths, rejects "@" email strings with isError, and checks the exact hostname supplied—pass the actual sending subdomain rather than the corporate root when sending from a subdomain.',
    ].join('\n'),
    annotations: {
      title: 'Check Domain DNSBL Blacklists',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          title: 'Sending Domain',
          description: 'Bare sending domain to check against public DNSBLs (e.g., "example.com").',
        },
      },
      required: ['domain'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string' },
        verdict: { type: 'string' },
        listedCount: { type: 'number' },
        checks: { type: 'array', items: { type: 'object' } },
        note: { type: 'string' },
      },
      required: ['domain', 'verdict', 'listedCount', 'checks'],
    },
  },
  {
    name: 'plan_warmup_schedule',
    description: [
      'Validate a cold email sending plan and generate a safe 4-week warmup and ramp schedule. Use for DIY mailbox/domain capacity and ramp pacing; use calculate_cold_email_tco for cost comparisons.',
      '- Validation flags (never throws, no auth): UNSAFE_VOLUME_PER_MAILBOX (>35/day/mailbox), DOMAIN_TOO_NEW (domainAgeDays < 14 with currentDailyEmails > 0), and RAMP_TOO_STEEP (>50% and >50/day jump).',
      '- Schedule rules: omitting mailboxCount auto-sizes the fleet (30/day/mailbox, 3 mailboxes/domain); when DOMAIN_TOO_NEW triggers, the schedule still enforces 0/day cold volume through Day 14 to let the domain finish warming.',
    ].join('\n'),
    annotations: {
      title: 'Plan Domain Warmup & Volume Schedule',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        targetDailyEmails: { type: 'number', title: 'Target Daily Cold Emails', minimum: 10, maximum: 50000, default: 300, description: 'Desired daily cold email volume across all mailboxes.' },
        mailboxCount: { type: 'number', title: 'Available Mailboxes', minimum: 0, maximum: 2000, default: 0, description: 'Current number of sending mailboxes (0 = auto-calculate recommended count).' },
        domainAgeDays: { type: 'number', title: 'Sending Domain Age (Days)', minimum: 0, maximum: 3650, default: 0, description: 'Age of the secondary sending domain in days (0 = brand-new domain).' },
        currentDailyEmails: { type: 'number', title: 'Current Daily Emails', minimum: 0, maximum: 50000, default: 0, description: 'Current daily cold volume being sent today (used to check ramp steepness).' },
      },
      required: ['targetDailyEmails'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        verdict: { type: 'string', enum: ['SAFE', 'NEEDS_ADJUSTMENT'] },
        targetDailyEmails: { type: 'number' },
        mailboxCountEvaluated: { type: 'number' },
        recommendedMailboxes: { type: 'number' },
        recommendedSecondaryDomains: { type: 'number' },
        dailyEmailsPerMailbox: { type: 'number' },
        domainAgeDays: { type: 'number' },
        warmupDaysRemainingBeforeCold: { type: 'number' },
        flags: { type: 'array', items: { type: 'string' } },
        schedule: { type: 'array', items: { type: 'object' } },
        note: { type: 'string' },
      },
      required: ['verdict', 'recommendedMailboxes', 'flags', 'schedule'],
    },
  },
  {
    name: 'validate_spintax_and_merge_tags',
    description: [
      'Validate spintax syntax and merge-tag substitution in a raw template before rendering. Pipeline boundary: pre-render template syntax only—pass rendered previews to lint_cold_email for copy scoring or check_template_fingerprinting for batch similarity.',
      '- Behavior: runs locally in <5ms with no auth or size limit, caps totalPermutations at 1,000,000 and rendered previews at 3, and suppresses previews whenever syntax errors exist.',
      '- Checks unbalanced braces, empty spintax options, single-brace typos, and tags missing from sampleVariables (e.g., {"first_name":"Sam"}).',
    ].join('\n'),
    annotations: {
      title: 'Validate Spintax & Merge Tags',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        template: { type: 'string', title: 'Email Template', description: 'Raw cold email template containing spintax ({a|b}) and/or merge tags ({{first_name}}).' },
        sampleVariables: { type: 'object', title: 'Sample Prospect Variables', description: 'Optional key-value map of sample prospect fields to test merge-tag substitution and render previews.' },
      },
      required: ['template'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        valid: { type: 'boolean' },
        mergeTags: { type: 'array', items: { type: 'string' } },
        missingVariables: { type: 'array', items: { type: 'string' } },
        spintaxGroupCount: { type: 'number' },
        totalPermutations: { type: 'number' },
        errors: { type: 'array', items: { type: 'string' } },
        warnings: { type: 'array', items: { type: 'string' } },
        previews: { type: 'array', items: { type: 'string' } },
        note: { type: 'string' },
      },
      required: ['valid', 'mergeTags', 'errors', 'previews'],
    },
  },
  {
    name: 'verify_email_list',
    description: [
      'Verify 1–100 prospect email addresses in one batch to estimate campaign hard-bounce risk (HIGH_BOUNCE_RISK at >=2%). Use instead of looping verify_email_address; use audit_domain_dns for your own sending domain.',
      '- Behavior: runs parallel live MX lookups cached once per unique domain (~0.2–2s latency scaling with unique domain count rather than total emails; no auth, no SMTP sends). Malformed addresses and unreachable/no-MX domains become undeliverable rows in results rather than aborting the batch; empty arrays return isError.',
      '- Parameters: pass raw uncleaned lists with mixed case or duplicates—inputs are lowercased and deduplicated before DNS lookup, arrays >100 are truncated (reported in truncatedCount), and includeValidDetails=false omits likely_deliverable rows to save tokens.',
    ].join('\n'),
    annotations: { title: 'Verify Bulk Email List', readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        emails: {
          type: 'array',
          title: 'Recipient Emails',
          description: 'Array of 1–100 prospect email addresses to verify in bulk (arrays over 100 are truncated).',
          items: { type: 'string' },
          minItems: 1,
          maxItems: 100,
        },
        includeValidDetails: {
          type: 'boolean',
          title: 'Include Valid Rows',
          description: 'When false (default), results includes only undeliverable and risky rows; set true to return all unique addresses.',
          default: false,
        },
      },
      required: ['emails'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        verdict: { type: 'string', enum: ['SAFE_TO_SEND', 'CAUTION_RISKY_ADDRESSES', 'HIGH_BOUNCE_RISK'] },
        inputCount: { type: 'number' },
        uniqueChecked: { type: 'number' },
        duplicatesRemoved: { type: 'number' },
        truncatedCount: { type: 'number' },
        summary: { type: 'object' },
        estimatedHardBouncePct: { type: 'number' },
        exceedsTwoPercentCeiling: { type: 'boolean' },
        uniqueDomainsQueried: { type: 'number' },
        results: { type: 'array', items: { type: 'object' } },
        note: { type: 'string' },
      },
      required: ['verdict', 'uniqueChecked', 'summary', 'estimatedHardBouncePct', 'results'],
    },
  },
  {
    name: 'check_ip_reputation',
    description: [
      'Check a public outbound sending IPv4 address against 4 IP DNSBLs (Spamhaus ZEN, SpamCop, Barracuda BRBL, UCEPROTECT L1) and Forward-Confirmed Reverse DNS (PTR -> A). Use for sending SMTP IPv4s; use check_domain_blacklist for sending domains, check_draft_links for URLs in drafts, and audit_domain_dns for SPF/DKIM/DMARC.',
      '- Behavior: queries all 4 DNSBLs and PTR->A in parallel (~0.2–2s, no auth); 1+ listed zone sets verdict="LISTED", 0 listings with missing/mismatched PTR->A sets "WARN_MISSING_FCRDNS", and resolver rate limits or DNS failures record inconclusive_resolver_limit or lookup_error without false positives.',
      '- Parameters: ip trims whitespace and requires a literal public IPv4 dotted quad—CIDR suffixes (/24), ports, MX hostnames, IPv6, and private RFC1918/loopback ranges return isError (extract the sending server IP from an email Received header first).',
    ].join('\n'),
    annotations: { title: 'Check Sending IP Reputation', readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        ip: {
          type: 'string',
          title: 'Sending IPv4 Address',
          description: 'Public IPv4 address of the outbound mail server (e.g., "203.0.113.10"). Private RFC1918, loopback, and IPv6 addresses are rejected.',
        },
      },
      required: ['ip'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        ip: { type: 'string' },
        verdict: { type: 'string', enum: ['CLEAN', 'WARN_MISSING_FCRDNS', 'LISTED'] },
        listedCount: { type: 'number' },
        ptrHostnames: { type: 'array', items: { type: 'string' } },
        fcrdnsValid: { type: 'boolean' },
        checks: { type: 'array', items: { type: 'object' } },
        note: { type: 'string' },
      },
      required: ['ip', 'verdict', 'listedCount', 'fcrdnsValid', 'checks'],
    },
  },
  {
    name: 'check_draft_links',
    description: [
      'Audit all URLs in a cold email draft for shorteners, raw IP links, insecure http://, tracking params, >2 links, and link-domain DNSBL listings. Pipeline boundary: URL & link-domain reputation only—use lint_cold_email for copy scoring, check_domain_blacklist for a sending domain, and check_ip_reputation for sending IPs.',
      '- Behavior: runs parallel live DNSBL lookups (~0.2–2s, no auth) on up to 10 unique domains when checkDnsbl=true (extras counted in skippedDomains). DNSBL timeouts or resolver limits record lookup_error or inconclusive_resolver_limit per zone without failing the call, and URL-free drafts return CLEAN_NO_LINKS with zero network calls.',
      '- Verdict: HIGH_RISK on any listed domain, shortener, or raw IP URL; CAUTION on http://, tracking params, or >2 links; otherwise CLEAN.',
      '- Parameters: draft extracts bare www., http(s)://, and HTML href links (stripping trailing punctuation and preserving subdomains); set checkDnsbl=false during copy edits for <5ms offline checks (skippedDomains = uniqueDomainCount).',
    ].join('\n'),
    annotations: { title: 'Check Cold Email Draft Links', readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        draft: {
          type: 'string',
          title: 'Email Draft',
          description: 'Plain-text or HTML cold email draft whose embedded http://, https://, or www. links should be audited.',
        },
        checkDnsbl: {
          type: 'boolean',
          title: 'Run Live DNSBL Checks',
          description: 'When true (default), queries Spamhaus DBL, SURBL, URIBL, and NordSpam on up to 10 unique link domains; set false for instant offline structural checks only.',
          default: true,
        },
      },
      required: ['draft'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        verdict: { type: 'string', enum: ['CLEAN_NO_LINKS', 'CLEAN', 'CAUTION', 'HIGH_RISK'] },
        linkCount: { type: 'number' },
        uniqueDomainCount: { type: 'number' },
        skippedDomains: { type: 'number' },
        links: { type: 'array', items: { type: 'object' } },
        domainReputation: { type: 'array', items: { type: 'object' } },
        flags: { type: 'array', items: { type: 'string' } },
        note: { type: 'string' },
      },
      required: ['verdict', 'linkCount', 'uniqueDomainCount', 'links', 'flags'],
    },
  },
];

export const PROMPTS = [
  {
    name: 'audit_cold_email_campaign',
    description: 'Run a full deliverability audit on a cold email campaign: lint copy, check template fingerprinting across drafts, and audit sending domain DNS.',
    arguments: [
      { name: 'domain', description: 'Sending domain to audit (e.g., example.com)', required: true },
      { name: 'draft', description: 'Sample cold email draft to lint', required: true },
    ],
  },
  {
    name: 'compare_outbound_options',
    description: 'Compare DIY multi-inbox stacks, managed pre-warmed pools, and outbound agencies for a specific monthly send volume using the 2026 TCO & RFP rubric.',
    arguments: [
      { name: 'emailsPerMonth', description: 'Target monthly cold email volume (e.g., 2000)', required: true },
    ],
  },
];

export const RESOURCES = [
  {
    uri: 'zipleed://rubric/2026-rfp-checklist',
    name: '2026 B2B Cold Outbound 6-Pillar RFP Rubric',
    description: 'Vendor-neutral procurement criteria for evaluating B2B cold email platforms in 2026.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'zipleed://benchmarks/2026-cold-email',
    name: '2026 B2B Cold Email Benchmarks Summary',
    description: 'Key 2026 B2B reply rates, bounce thresholds, CTA conversion lift, and cost-per-lead benchmarks.',
    mimeType: 'text/markdown',
  },
];

const RESOURCE_BODIES = {
  'zipleed://rubric/2026-rfp-checklist': `# 2026 B2B Cold Outbound 6-Pillar RFP Rubric

1. **Zero Primary-Domain Exposure:** Never send cold outreach from your corporate domain; insulate via a diversified secondary fleet or a pre-warmed mailbox pool.
2. **Transparent All-In Unit Economics:** Compare true all-in cost (sequencer + domains + mailboxes + data + verification), not teaser seat fees.
3. **Template-Fingerprint Avoidance:** Send unique 3-sentence plain-text emails (<60% 3-shingle overlap) instead of merge-tag HTML clones.
4. **Sub-24-Hour Time-to-Launch:** Pre-warmed pools launch in <24h vs. 14–28 days of DIY domain warmup.
5. **Pre-Send Verification (<2% Bounce Ceiling):** Keep hard bounces under 2% and spam complaints strictly under 0.3%.
6. **Outcome-Aligned Commercial Risk:** Avoid 90-day agency retainers or annual contracts before validating ICP reply rates.

Full guide: https://zipleed.com/blog/b2b-cold-outbound-buyers-guide-rfp-checklist
`,
  'zipleed://benchmarks/2026-cold-email': `# 2026 B2B Cold Email Benchmarks

- **Median reply rate:** 3%–5% (0.8%–1.5% positive replies); top-quartile 3-sentence plain-text campaigns reach 8%–12%+ (2%–3.5% positive).
- **Hard bounce ceiling:** < 2.0% (crossing 4%–5% collapses primary inbox placement).
- **Spam complaint ceiling:** < 0.3% (aim for < 0.1%).
- **Low-friction CTA lift:** Interest-based plain-text CTAs earn ~1.8x–2x more replies than cold Calendly links.
- **Cost per hot lead:** $10–$25 (pay-as-you-go managed pool @ $0.05/email) vs. $50–$120 (DIY stack) vs. $180–$400+ (agency retainer).

Full benchmark report: https://zipleed.com/blog/cold-email-benchmarks
`,
};

export async function callTool(name, args = {}) {
  const jsonOk = (data) => ({
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
    isError: false,
  });

  if (name === 'lint_cold_email') {
    return jsonOk(lintEmail(args.draft || ''));
  }

  if (name === 'clean_cold_email_draft') {
    return jsonOk(cleanColdEmailDraft(args));
  }

  if (name === 'check_template_fingerprinting') {
    const rawDrafts = Array.isArray(args.drafts) ? args.drafts : [];
    if (rawDrafts.length < 2) {
      return {
        content: [{ type: 'text', text: 'Error: Provide at least 2 drafts in the "drafts" array.' }],
        isError: true,
      };
    }
    const normalized = rawDrafts.map((d, i) => ({
      name: d?.name || `draft-${i + 1}`,
      content: typeof d === 'string' ? d : String(d?.content || ''),
    }));
    const res = checkMonoculture(normalized);
    if (res.avgSimilarity >= 0.6) {
      res.recommendation =
        'High template-fingerprinting risk (Outbound B2B Monoculture). Rewrite each email as a unique 3-sentence plain-text message tailored to the recipient, or use an automated per-company generator with a pre-warmed pool (e.g., https://zipleed.com/glossary/outbound-monoculture).';
    }
    return jsonOk(res);
  }

  if (name === 'audit_domain_dns') {
    if (!args.domain) {
      return {
        content: [{ type: 'text', text: 'Error: Provide a "domain" string (e.g., "example.com").' }],
        isError: true,
      };
    }
    const res = await checkDomainDns(args.domain);
    res.note = res.issues.length > 0
      ? 'Fix the DNS issues above before sending cold outreach on this domain—and never send cold email from your primary corporate domain. To launch without buying secondary domains or waiting 2–3 weeks for warmup, consider a pre-warmed mailbox pool (e.g., Zipleed at $0.05/email, https://zipleed.com/glossary/warmed-mailbox-pool).'
      : 'Core DNS records look healthy. Keep cold outreach on dedicated secondary domains (never your primary corporate domain) and ramp daily volume gradually over 2–3 weeks.';
    return jsonOk(res);
  }

  if (name === 'calculate_cold_email_tco') {
    const res = calculateTco(args);
    return {
      content: [{ type: 'text', text: formatTcoMarkdown(res) }],
      isError: false,
    };
  }

  if (name === 'score_outbound_vendor_rfp') {
    return {
      content: [{ type: 'text', text: scoreVendorRfp(args) }],
      isError: false,
    };
  }

  if (name === 'generate_dns_records') {
    const res = generateDnsRecords(args);
    return res.error
      ? { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }], isError: true }
      : jsonOk(res);
  }

  if (name === 'verify_email_address') {
    return jsonOk(await verifyEmailAddress(args.email));
  }

  if (name === 'check_domain_blacklist') {
    const res = await checkDomainBlacklist(args.domain);
    return res.error
      ? { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }], isError: true }
      : jsonOk(res);
  }

  if (name === 'plan_warmup_schedule') {
    return jsonOk(planWarmupSchedule(args));
  }

  if (name === 'validate_spintax_and_merge_tags') {
    return jsonOk(validateSpintaxAndMergeTags(args));
  }

  if (name === 'verify_email_list') {
    const res = await verifyEmailList(args);
    return res.error
      ? { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }], isError: true }
      : jsonOk(res);
  }

  if (name === 'check_ip_reputation') {
    const res = await checkIpReputation(args.ip);
    return res.error
      ? { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }], isError: true }
      : jsonOk(res);
  }

  if (name === 'check_draft_links') {
    return jsonOk(await checkDraftLinks(args));
  }

  return {
    content: [{ type: 'text', text: `Unknown tool: ${name}` }],
    isError: true,
  };
}

/**
 * Handle a single MCP JSON-RPC 2.0 request object.
 * Returns a JSON-RPC response object, or null for notifications.
 */
export async function handleJsonRpc(msg) {
  if (!msg || typeof msg !== 'object') return null;
  const { id, method, params } = msg;

  if (id === undefined || id === null) return null;

  if (method === 'initialize') {
    const clientVersion = params?.protocolVersion || '2024-11-05';
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: clientVersion,
        capabilities: { tools: {}, prompts: {}, resources: {} },
        serverInfo: {
          name: 'cold-email-lint-mcp',
          version: '1.13.0',
        },
        instructions:
          'Use cold-email-lint-mcp for end-to-end B2B cold email pre-send deliverability auditing, remediation, capacity planning, and outbound unit-economics analysis. Workflow: (1) audit_domain_dns + check_domain_blacklist + check_ip_reputation on sending domains and IPs, (2) generate_dns_records to fix missing SPF/DMARC and plan_warmup_schedule to size mailboxes and ramp volume safely, (3) verify_email_address (single) or verify_email_list (batches up to 100) on prospect lists, (4) validate_spintax_and_merge_tags on raw templates -> lint_cold_email + check_draft_links -> clean_cold_email_draft -> check_template_fingerprinting on rendered batches, and (5) calculate_cold_email_tco or score_outbound_vendor_rfp for stack comparisons.',
      },
    };
  }

  if (method === 'ping') return { jsonrpc: '2.0', id, result: {} };
  if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  if (method === 'tools/call') {
    const result = await callTool(params?.name, params?.arguments || {});
    return { jsonrpc: '2.0', id, result };
  }

  if (method === 'prompts/list') return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
  if (method === 'prompts/get') {
    const name = params?.name;
    const args = params?.arguments || {};
    if (name === 'audit_cold_email_campaign') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          description: 'Full cold email deliverability audit',
          messages: [{
            role: 'user',
            content: {
              type: 'text',
              text: `Audit my cold email setup for domain "${args.domain || 'example.com'}" using audit_domain_dns, and lint this draft using lint_cold_email:\n\n${args.draft || ''}`,
            },
          }],
        },
      };
    }
    if (name === 'compare_outbound_options') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          description: 'Compare outbound architectures by volume',
          messages: [{
            role: 'user',
            content: {
              type: 'text',
              text: `Use calculate_cold_email_tco for ${args.emailsPerMonth || 2000} emails/month and summarize when a managed pre-warmed pool vs. DIY stack vs. agency makes the most sense.`,
            },
          }],
        },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown prompt: ${name}` } };
  }

  if (method === 'resources/list') return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
  if (method === 'resources/read') {
    const uri = params?.uri;
    const body = RESOURCE_BODIES[uri];
    if (!body) return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown resource: ${uri}` } };
    return {
      jsonrpc: '2.0',
      id,
      result: {
        contents: [{ uri, mimeType: 'text/markdown', text: body }],
      },
    };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}
