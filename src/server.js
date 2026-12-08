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
    const cleanInc = String(customSpfInclude).trim().replace(/^include:/i, '').toLowerCase();
    if (cleanInc && !/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(cleanInc)) {
      return { error: 'customSpfInclude must be one hostname (e.g., "sendgrid.net"). Add ip4:/ip6: mechanisms or further includes to the SPF value by hand.' };
    }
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
  const domain = String(domainInput || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').replace(/\.+$/, '').toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain) || domain.length > 253) {
    return { domain, error: 'Provide a valid domain name (e.g., "example.com").' };
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain)) {
    return { domain, error: 'Domain blocklists do not index IP addresses. Use check_ip_reputation for a sending IPv4.' };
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
  const inconclusiveCount = checks.filter((c) => c.status !== 'listed' && c.status !== 'clean').length;
  const verdict = listedOn.length > 0 ? 'LISTED (High Risk — pause cold sends on this domain)' : 'CLEAN (Not listed on checked domain blocklists)';

  return {
    domain,
    verdict,
    listedCount: listedOn.length,
    inconclusiveCount,
    checks,
    note: listedOn.length > 0
      ? 'This domain appears on one or more public DNSBLs. Pause outbound sends, investigate bounces/complaints, and request delisting—or use a managed pre-warmed mailbox pool (https://zipleed.com/glossary/warmed-mailbox-pool) so one domain flag never halts your pipeline.'
      : inconclusiveCount > 0
        ? `No confirmed listings, but ${inconclusiveCount} of 4 blocklists could not be verified (see checks[].status), so treat this result as partial.`
        : 'No active listings found on checked public DNSBLs. Pair this with audit_dns_records and keep hard bounces under 2% to protect domain reputation.',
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
  const inconclusiveCount = checks.filter((c) => c.status !== 'listed' && c.status !== 'clean').length;
  const verdict = listedOn.length > 0 ? 'LISTED' : !fcrdnsValid ? 'WARN_MISSING_FCRDNS' : 'CLEAN';
  const baseNote = listedOn.length > 0
    ? 'This sending IP is listed on one or more public IP DNSBLs. Pause outbound sends from this IP, rotate infrastructure, and request delisting.'
    : !fcrdnsValid
      ? 'IP is not listed on checked DNSBLs, but Forward-Confirmed Reverse DNS (PTR -> A) is missing or mismatched—configure PTR to avoid spam-folder filtering.'
      : 'IP is clean on checked DNSBLs with valid Forward-Confirmed Reverse DNS (FCrDNS).';

  return {
    ip,
    verdict,
    listedCount: listedOn.length,
    inconclusiveCount,
    ptrHostnames: ptrResult,
    fcrdnsValid,
    checks,
    note: inconclusiveCount > 0
      ? `${baseNote} ${inconclusiveCount} of 4 blocklists could not be verified (see checks[].status), so treat this result as partial.`
      : baseNote,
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
          return { domain, verdict: bl.verdict, listedCount: bl.listedCount, inconclusiveCount: bl.inconclusiveCount, checks: bl.checks };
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
      ? 'Remove listed domains, URL shorteners, or raw IP links before sending; use fix_cold_email or switch to a plain-text CTA.'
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
    title: 'Lint Cold Email',
    description: [
      'Score one rendered cold email draft from 0 to 100 for copy and deliverability defects. Use to diagnose a single draft without changing it; use fix_cold_email to get a corrected draft back, validate_spintax_and_merge_tags on raw templates, check_cold_email_links for link reputation, or check_template_fingerprinting on 2+ drafts.',
      '- Behavior: deterministic offline rule pass in <5ms with no auth, rate limits, LLM calls, or DNS lookups. Read-only: the draft is never rewritten, stored, or sent. Empty input scores 0 with EMPTY_BODY instead of throwing.',
      '- Scoring: starts at 100, subtracts each triggered rule\'s penalty once, and floors at 0. >=90 is send-ready grade A, though 100 means no rule fired, not guaranteed inbox placement.',
      '- Penalties: unfilled merge tag 25; body over 125 words 20, or over 85 words 8; HTML tags 18; fake Re:/Fwd: subject 15; 2+ http(s) URLs 15, or one URL 5; calendar link or timed-call ask 10; shouty subject 10; subject over 6 words 8; over 5 sentences 6; spam or cliché phrases 6 each, capped at 24.',
      '- Parameters: in draft, an optional "Subject: <text>" line 1 enables the subject rules; otherwise line 1 counts as body. Expand {{merge_tags}} and strip signatures first, since signature words and links are scored as body.',
    ].join('\n'),
    annotations: {
      title: 'Lint Cold Email',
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
          description: 'Rendered cold email text to score.',
        },
      },
      required: ['draft'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        score: { type: 'number', description: 'Deliverability and copy quality score from 0 to 100 (>=90 is send-ready).' },
        grade: { type: 'string', enum: ['A', 'B', 'C', 'D', 'F'], description: 'Letter grade mapped from score (A>=90, B>=75, C>=60, D>=40, F<40).' },
        metrics: { type: 'object', description: 'Word count, sentence count, and average sentence length metrics.' },
        issues: {
          type: 'array',
          description: 'Detected copy or deliverability findings.',
          items: {
            type: 'object',
            properties: {
              severity: { type: 'string', enum: ['error', 'warn'], description: 'error for deliverability blockers; warn for reply-rate drags.' },
              code: { type: 'string', description: 'Machine-readable rule identifier (e.g., HTML_DETECTED, EMPTY_BODY).' },
              message: { type: 'string', description: 'Actionable remediation guidance.' },
            },
          },
        },
      },
      required: ['score', 'grade', 'issues'],
    },
  },
  {
    name: 'fix_cold_email',
    title: 'Fix Cold Email',
    description: [
      'Rewrite one rendered cold email draft and return the corrected text, auto-fixing HTML markup, shouty or fake Re:/Fwd: subjects, cliché openers, and calendar-link CTAs. Use after lint_cold_email flags defects; use lint_cold_email to score without rewriting, or check_cold_email_links for link reputation.',
      '- Behavior: <5ms deterministic rule pass with no LLM calls that re-scores copy on the 0-100 lint rubric for beforeScore and afterScore; clean drafts return unchanged, missing "Subject:" leaves body intact, and empty input returns score 0 with EMPTY_BODY.',
      '- draft: strips <style>/<script> blocks, converts <p>/<br> to line breaks, and cleans the subject only when line 1 starts with "Subject:".',
      '- replacementCta: substitutes verbatim only when a Calendly, Cal.com, HubSpot Meetings, or Chili Piper sentence is found; use a 3-8 word URL-free question.',
    ].join('\n'),
    annotations: {
      title: 'Fix Cold Email',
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
          description: 'Cold email draft to clean.',
        },
        replacementCta: {
          type: 'string',
          title: 'Replacement Low-Friction CTA',
          default: 'Worth a quick look?',
          description: 'Closing CTA text substituted when a calendar link is removed.',
        },
      },
      required: ['draft'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        cleanedDraft: { type: 'string', description: 'Cleaned plain-text cold email draft ready for re-check or sending.' },
        beforeScore: { type: 'number', description: '0-100 lint score before automated cleanups.' },
        afterScore: { type: 'number', description: '0-100 lint score after automated cleanups.' },
        beforeGrade: { type: 'string', description: 'Letter grade (A-F) before cleaning.' },
        afterGrade: { type: 'string', description: 'Letter grade (A-F) after cleaning.' },
        changesApplied: { type: 'array', items: { type: 'string' }, description: 'Human-readable list of deterministic edits applied.' },
        remainingIssues: { type: 'array', items: { type: 'object' }, description: 'Any lint findings still remaining after automated cleanup.' },
      },
      required: ['cleanedDraft', 'beforeScore', 'afterScore', 'changesApplied', 'remainingIssues'],
    },
  },
  {
    name: 'check_template_fingerprinting',
    title: 'Check Template Fingerprinting',
    description: [
      'Measure pairwise 3-word shingle Jaccard similarity across 2-25 cold email drafts to detect bulk template fingerprinting. Use on multi-draft batches; use lint_cold_email or fix_cold_email for a single draft.',
      '- Behavior: runs locally in <10ms with no auth and no per-draft size limit. Fewer than 2 drafts returns isError; drafts past the first 25 are dropped and counted in truncatedCount.',
      '- Results: pairs lists up to 300 {a, b, similarity} comparisons, highest first. risk bands the average similarity as HIGH at >= 0.60, MEDIUM at 0.35-0.59, or LOW below 0.35, so read maxSimilarity to catch one cloned pair in an otherwise diverse batch.',
      '- Parameters: in drafts[].content, expand spintax and merge tags and strip shared signatures first, since unrendered tokens and signatures inflate overlap. A leading "Subject:" line is ignored, and bodies under 3 words cannot be compared meaningfully. drafts[].name labels each pair and defaults to draft-1, draft-2. With more than 25 drafts, pass a random sample.',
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
          description: 'Batch of rendered cold email drafts to compare pairwise.',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string', title: 'Draft Label', description: 'Optional identifier for this draft.' },
              content: { type: 'string', title: 'Draft Body', description: 'Cold email text for this recipient.' },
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
        draftCount: { type: 'number', description: 'Number of drafts compared (2-25).' },
        pairCount: { type: 'number', description: 'Number of pairwise comparisons made (1-300).' },
        truncatedCount: { type: 'number', description: 'Drafts beyond the 25-draft cap that were dropped without comparison.' },
        avgSimilarity: { type: 'number', description: 'Mean pairwise 3-shingle Jaccard similarity from 0 to 1.' },
        maxSimilarity: { type: 'number', description: 'Highest pairwise 3-shingle Jaccard similarity from 0 to 1.' },
        risk: { type: 'string', description: 'Fingerprinting risk band on avgSimilarity: HIGH (>=0.60), MEDIUM (0.35-0.59), or LOW (<0.35).' },
        pairs: {
          type: 'array',
          description: 'Pairwise similarity comparisons sorted descending by overlap.',
          items: {
            type: 'object',
            properties: {
              a: { type: 'string', description: 'First draft label.' },
              b: { type: 'string', description: 'Second draft label.' },
              similarity: { type: 'number', description: 'Jaccard similarity from 0 to 1.' },
            },
          },
        },
        recommendation: { type: 'string', description: 'Remediation guidance included when risk reaches HIGH.' },
      },
      required: ['avgSimilarity', 'maxSimilarity', 'risk'],
    },
  },
  {
    name: 'audit_dns_records',
    description: [
      'Query live public DNS records for a sending domain: MX, SPF (v=spf1), DMARC (_dmarc), and 8 common DKIM selectors (google, selector1, selector2, default, k1, mail, s1, s2). Use first on your sending domain; follow with generate_dns_records to fix missing SPF/DMARC, check_domain_blacklist for DNSBLs, or verify_email_address for recipients.',
      '- Behavior: runs parallel live DNS queries in ~100–600ms with no auth; missing or unresolvable records return null or empty arrays and append findings to issues without throwing, custom DKIM selectors outside the 8 defaults are not probed, and an empty domain returns isError.',
      '- Parameters: pass the exact From-header sending subdomain rather than your corporate root (SPF, MX, and DKIM resolve strictly on that host, whereas only _dmarc has organizational-root fallback); https:// schemes/paths are stripped, Unicode IDNs must use xn-- punycode, and "@" emails or ports fail lookup.',
    ].join('\n'),
    annotations: {
      title: 'Audit DNS Records (SPF/DMARC/DKIM/MX)',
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
    title: 'Calculate Cold Email TCO',
    description: [
      'Model monthly B2B cold email TCO across a managed pre-warmed pool (Zipleed @ $0.05/email), a DIY multi-inbox stack, and an agency ($5,000/mo). Use for volume-based dollar modeling; use score_outbound_vendor_rfp for qualitative vendor grading.',
      '- Behavior: deterministic offline USD model in <5ms. DIY cost rises in steps, one mailbox per 600 sends plus pricing tiers at 2k, 5k, 10k, and 25k, and real vendor quotes vary ±20-30%.',
      '- Returns: a Markdown table of monthly cost, cost per email, cost per hot lead, and launch time per option, plus the cheaper of managed or DIY at that volume (they cross between roughly 4.5k and 6k sends/month).',
      '- Parameters: emailsPerMonth is combined monthly sends across all active sequences. expectedHotLeadRate is a decimal fraction (0.005 conservative, 0.02 top-quartile) that scales cost per hot lead only, never monthly spend. Out-of-range values clamp silently to schema bounds, so 1 meant as 1% becomes 10%.',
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
          description: 'Target monthly cold email send volume.',
        },
        expectedHotLeadRate: {
          type: 'number',
          title: 'Expected Hot Lead Rate',
          minimum: 0.001,
          maximum: 0.1,
          default: 0.005,
          description: 'Expected positive/hot-lead reply rate as a decimal fraction.',
        },
      },
    },
  },
  {
    name: 'score_outbound_vendor_rfp',
    title: 'Score Outbound Vendor (2026 RFP Rubric)',
    description: [
      'Grade a B2B cold outbound vendor or stack against 6 named 2026 RFP pillars: Domain Isolation, Launch Speed, Zero Fixed Overhead, Copy Uniqueness, Pre-Send Verification, and No Lock-In. Use for qualitative procurement grading; use calculate_cold_email_tco for monthly dollar TCO.',
      '- Behavior: <5ms offline rubric with no auth that never throws, returning a Markdown PASS/FAIL table, X/6 score from A+ at 6/6 down to D at <=2/6, and a volume-crossover note when <5 pillars pass.',
      '- Parameters: omitted fields default to a passing 6/6 baseline, so set all 6 vendor facts explicitly. Sum all recurring base fees into fixedMonthlyOverheadUsd where only 0 passes, warmupDaysRequired <= 1 passes, and requiresMultiMonthLockIn=true fails No Lock-In.',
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
        vendorName: { type: 'string', title: 'Vendor or Stack Name', default: 'Candidate Stack', description: 'Display label for the vendor or stack.' },
        primaryDomainIsolated: { type: 'boolean', title: 'Primary Domain Isolated', default: true, description: 'Whether cold outreach is isolated from the primary corporate domain.' },
        warmupDaysRequired: { type: 'number', title: 'Warmup Days Required', minimum: 0, maximum: 90, default: 0, description: 'Days of warmup/onboarding before first live send.' },
        fixedMonthlyOverheadUsd: { type: 'number', title: 'Fixed Monthly Overhead (USD)', minimum: 0, default: 0, description: 'Recurring fixed monthly USD cost before sending.' },
        usesUniquePlainText: { type: 'boolean', title: 'Unique Plain-Text Copy', default: true, description: 'Whether each prospect receives unique plain-text copy.' },
        preSendVerificationIncluded: { type: 'boolean', title: 'Built-In Pre-Send Verification', default: true, description: 'Whether recipient verification runs automatically pre-send.' },
        requiresMultiMonthLockIn: { type: 'boolean', title: 'Multi-Month Lock-In', default: false, description: 'Whether multi-month or annual commitment is required.' },
      },
    },
  },
  {
    name: 'generate_dns_records',
    title: 'Generate SPF & DMARC DNS Records',
    description: [
      'Synthesize SPF and DMARC TXT records plus DKIM setup steps for a cold-sending domain. Use after audit_dns_records flags missing or weak records; use audit_dns_records to query live DNS.',
      '- Behavior: offline string generation in <5ms with no auth, no rate limits, no DNS lookups, and no registrar writes.',
      '- Output: always 2 TXT records to publish yourself: SPF at host "@" ("v=spf1 <includes> ~all") and DMARC at host "_dmarc" (p=<dmarcPolicy>, rua, pct=100, relaxed alignment). No DKIM key is generated; dkimNextStep gives the provider steps.',
      '- Publishing: merge the SPF value into any existing v=spf1 record, since two SPF TXT records fail RFC 7208.',
      '- domain: record hosts are relative to this hostname, so pass the exact sending domain or subdomain. https:// schemes and paths are stripped; "@" emails and non-punycode IDNs return isError.',
      '- provider: sets the base SPF include (_spf.google.com, spf.protection.outlook.com, or none for custom_smtp) and which DKIM steps are returned.',
      '- customSpfInclude: appends one include hostname, with or without the "include:" prefix; ip4: mechanisms or multiple hosts return isError. With custom_smtp and no customSpfInclude the SPF value is "v=spf1 ~all", which authorizes no sender.',
      '- dmarcPolicy: on a domain that already sends mail, start at none and tighten once rua reports show aligned SPF or DKIM.',
      '- dmarcReportEmail: blank or "@"-less values become dmarc@<domain>, so create that mailbox. An address on another domain needs that domain to publish a <domain>._report._dmarc TXT authorization.',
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
        domain: { type: 'string', description: 'Normalized sending domain.' },
        provider: { type: 'string', description: 'Selected mailbox provider enum value.' },
        records: {
          type: 'array',
          description: 'Copy-paste TXT records (@ SPF and _dmarc DMARC) to publish at your DNS host.',
          items: {
            type: 'object',
            properties: {
              type: { type: 'string', description: 'DNS record type (TXT).' },
              host: { type: 'string', description: 'DNS host label (@ or _dmarc).' },
              value: { type: 'string', description: 'TXT record value string.' },
              purpose: { type: 'string', description: 'Role of this authentication record.' },
            },
          },
        },
        dkimNextStep: { type: 'string', description: 'Provider-specific instructions for generating and publishing the 2048-bit DKIM key.' },
        deliverabilityNote: { type: 'string', description: 'Operational domain-isolation and warmup guidance.' },
      },
      required: ['domain', 'records', 'dkimNextStep'],
    },
  },
  {
    name: 'verify_email_address',
    description: [
      'Verify one B2B prospect recipient email address via syntax, disposable/role/free-provider rules, and live MX lookup. Use for a single recipient; use verify_email_list for batches of 2–100, and audit_dns_records or check_domain_blacklist for your own sending domain.',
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
    title: 'Check Domain DNSBL Blacklists',
    description: [
      'Check one domain name against 4 domain DNSBLs: Spamhaus DBL, SURBL, URIBL, and NordSpam. Use on a hostname you already have, typically your sending domain alongside audit_dns_records; use check_cold_email_links when you have draft text, since it extracts each link host and runs this same lookup, check_ip_reputation for IPs, and verify_email_address for recipients.',
      '- Behavior: runs 4 parallel live DNS lookups in 100-500ms with no auth, no caching, and no internal retries; checks[] keeps a fixed zone order.',
      '- Results: verdict is LISTED on 1+ confirmed hit (pause cold sends from that domain and request delisting), otherwise CLEAN. CLEAN only means no confirmed listing: inconclusiveCount > 0 marks zones that were not verified. inconclusive_resolver_limit means the blocklist refused a public or over-quota DNS resolver, so treat that zone as unknown and do not retry; lookup_error is a transient DNS failure, so retry once after a few seconds.',
      '- domain: pass the exact sending hostname, since subdomains are checked as given with no fallback to the corporate root. Case, https:// schemes, paths, and trailing dots are normalized away; Unicode IDNs must be converted to xn-- punycode first; "@" emails, ports, IPv4 literals, and single-label hosts return isError before any DNS query.',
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
          description: 'Sending domain or subdomain hostname to check, in ASCII (e.g., "mail.outreach-acme.com").',
        },
      },
      required: ['domain'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Normalized ASCII sending domain queried.' },
        verdict: { type: 'string', description: 'LISTED when 1+ blocklist confirms a listing; CLEAN when no confirmed listings are found.' },
        listedCount: { type: 'number', description: 'Count of DNSBL zones returning a confirmed listing (0-4).' },
        inconclusiveCount: { type: 'number', description: 'Count of DNSBL zones that could not be verified (inconclusive_resolver_limit or lookup_error); CLEAN is partial when above 0.' },
        checks: {
          type: 'array',
          description: 'Per-zone DNSBL results in fixed 4-zone order.',
          items: {
            type: 'object',
            properties: {
              list: { type: 'string', description: 'Blocklist display name.' },
              zone: { type: 'string', description: 'Queried DNSBL zone hostname.' },
              status: { type: 'string', enum: ['clean', 'listed', 'inconclusive_resolver_limit', 'lookup_error'], description: 'Zone lookup outcome.' },
            },
          },
        },
        note: { type: 'string', description: 'Downstream deliverability action guidance.' },
      },
      required: ['domain', 'verdict', 'listedCount', 'checks'],
    },
  },
  {
    name: 'plan_warmup_schedule',
    title: 'Plan Domain Warmup & Volume Schedule',
    description: [
      'Validate a cold email sending plan and generate a safe 4-week warmup and ramp schedule. Use for DIY mailbox/domain capacity and ramp pacing; use calculate_cold_email_tco for cost comparisons.',
      '- Behavior: <5ms offline check with no auth that never throws; flags >35 sends/day/mailbox, live sends on domains <14 days old, or jumps >50% and >50/day, and locks Days 1-14 cold volume to 0/day when domainAgeDays < 14.',
      '- Parameters: targetDailyEmails and currentDailyEmails are fleet-wide daily totals across all mailboxes, not per-mailbox rates, and clamp silently to schema bounds. Setting mailboxCount=0 switches from auditing a fixed fleet to auto-sizing at 30/day/mailbox and 3 mailboxes/domain.',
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
        targetDailyEmails: { type: 'number', title: 'Target Daily Cold Emails', minimum: 10, maximum: 50000, default: 300, description: 'Desired total daily cold email volume.' },
        mailboxCount: { type: 'number', title: 'Available Mailboxes', minimum: 0, maximum: 2000, default: 0, description: 'Sending mailbox count (0 auto-calculates).' },
        domainAgeDays: { type: 'number', title: 'Sending Domain Age (Days)', minimum: 0, maximum: 3650, default: 0, description: 'Age of the sending domain in days.' },
        currentDailyEmails: { type: 'number', title: 'Current Daily Emails', minimum: 0, maximum: 50000, default: 0, description: 'Current total daily cold emails sent.' },
      },
      required: ['targetDailyEmails'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        verdict: { type: 'string', enum: ['SAFE', 'NEEDS_ADJUSTMENT'], description: 'SAFE when all safety ceilings hold; NEEDS_ADJUSTMENT when any flag triggers.' },
        targetDailyEmails: { type: 'number', description: 'Clamped fleet-wide daily cold email target.' },
        mailboxCountEvaluated: { type: 'number', description: 'Mailbox count evaluated (caller-supplied or auto-sized).' },
        recommendedMailboxes: { type: 'number', description: 'Minimum safe mailbox count at 30 cold sends/day/mailbox.' },
        recommendedSecondaryDomains: { type: 'number', description: 'Minimum secondary domains at 3 mailboxes/domain.' },
        dailyEmailsPerMailbox: { type: 'number', description: 'Resulting daily cold emails per mailbox.' },
        domainAgeDays: { type: 'number', description: 'Clamped sending-domain age in days.' },
        warmupDaysRemainingBeforeCold: { type: 'number', description: 'Remaining warmup-only days before reaching the 14-day floor.' },
        flags: { type: 'array', items: { type: 'string' }, description: 'Triggered violation codes (UNSAFE_VOLUME_PER_MAILBOX, DOMAIN_TOO_NEW, RAMP_TOO_STEEP).' },
        schedule: { type: 'array', items: { type: 'object' }, description: '4-week phased warmup and cold-volume ramp schedule.' },
        note: { type: 'string', description: 'Actionable deliverability recommendation.' },
      },
      required: ['verdict', 'recommendedMailboxes', 'flags', 'schedule'],
    },
  },
  {
    name: 'validate_spintax_and_merge_tags',
    description: [
      'Validate spintax syntax and merge-tag substitution in a raw template before rendering. Pipeline boundary: pre-render template syntax only; pass rendered previews to lint_cold_email for copy scoring or check_template_fingerprinting for batch similarity.',
      '- Behavior: runs locally in <5ms with no auth or size limit, caps totalPermutations at 1,000,000 and previews at 3, flags unbalanced braces or empty options, and suppresses previews whenever syntax errors exist.',
      '- Parameters: template parses flat single-brace {a|b} as spintax (nested braces are unsupported and single-brace {var} without "|" warns SINGLE_OPTION_BRACE) while extracting both {{tag}} and [Tag] merge tokens. Pass sampleVariables keys case-sensitively without braces ({"first_name":"Sam"}); omitting sampleVariables skips missing-variable checks, whereas a partial map flags any omitted or blank key.',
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
        template: { type: 'string', title: 'Email Template', description: 'Raw cold email template string.' },
        sampleVariables: { type: 'object', title: 'Sample Prospect Variables', description: 'Optional map of variable names to sample values.' },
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
      'Verify 1–100 prospect email addresses in one batch to estimate campaign hard-bounce risk (HIGH_BOUNCE_RISK at >=2%). Use instead of looping verify_email_address; use audit_dns_records for your own sending domain.',
      '- Behavior: runs parallel live MX lookups cached once per unique domain (~0.2–2s latency scaling with unique domain count rather than total emails; no auth, no SMTP sends). Malformed addresses and unreachable/no-MX domains become undeliverable rows in results rather than aborting the batch; empty arrays return isError.',
      '- Parameters: pass bare addresses (strip "Name <a@b.com>" wrappers first, as angle brackets score undeliverable); mixed case and duplicates are normalized before MX lookup, lists >100 truncate to 100 (reported in truncatedCount), valid Gmail/role addresses classify as risky, and includeValidDetails=false omits likely_deliverable rows to save tokens.',
    ].join('\n'),
    annotations: { title: 'Verify Bulk Email List', readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        emails: {
          type: 'array',
          title: 'Recipient Emails',
          description: 'Batch of prospect recipient email addresses.',
          items: { type: 'string' },
          minItems: 1,
          maxItems: 100,
        },
        includeValidDetails: {
          type: 'boolean',
          title: 'Include Valid Rows',
          description: 'Whether to include likely_deliverable rows in results.',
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
    title: 'Check Sending IP Reputation',
    description: [
      'Check a sending IPv4 against 4 DNSBLs (Spamhaus ZEN, SpamCop, Barracuda, UCEPROTECT L1) and Forward-Confirmed Reverse DNS (PTR -> A). Use for dedicated or custom-SMTP IPs, since Google Workspace and Microsoft 365 send from rotating shared pools; use check_domain_blacklist for domains, check_cold_email_links for draft URLs, or audit_dns_records for DNS auth.',
      '- Behavior: parallel live DNS lookups in 0.2-2s with no auth, retries, or result cache, so a delisting shows once the blocklist DNS TTL expires. Zone failures never throw.',
      '- Results: verdict is LISTED on 1+ confirmed hit (pause sends and request delisting), WARN_MISSING_FCRDNS when no PTR hostname resolves back to the IP, otherwise CLEAN. inconclusiveCount > 0 means only some zones answered: retry lookup_error once after a few seconds, but not inconclusive_resolver_limit, where the blocklist refused the DNS resolver.',
      '- Parameters: ip is one public dotted-quad IPv4 per call, taken from a Received header of a test send rather than the web-host A record. Whitespace is trimmed; private, loopback, and link-local ranges, IPv6, hostnames, CIDR, and ports return isError before any DNS query.',
    ].join('\n'),
    annotations: { title: 'Check Sending IP Reputation', readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        ip: {
          type: 'string',
          title: 'Sending IPv4 Address',
          description: 'Outbound SMTP server IPv4 address (e.g., "203.0.113.10").',
        },
      },
      required: ['ip'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        ip: { type: 'string', description: 'Validated public IPv4 address queried.' },
        verdict: { type: 'string', enum: ['CLEAN', 'WARN_MISSING_FCRDNS', 'LISTED'], description: 'LISTED on 1+ DNSBL hit; WARN_MISSING_FCRDNS when clean but PTR->A fails; CLEAN when unblocked with valid FCrDNS.' },
        listedCount: { type: 'number', description: 'Number of IP DNSBL zones confirming a listing (0-4).' },
        inconclusiveCount: { type: 'number', description: 'Number of IP DNSBL zones that could not be verified (inconclusive_resolver_limit or lookup_error); the verdict is partial when above 0.' },
        ptrHostnames: { type: 'array', items: { type: 'string' }, description: 'Reverse-DNS PTR hostnames returned for this IP.' },
        fcrdnsValid: { type: 'boolean', description: 'True when at least one PTR hostname resolves forward back to this IP.' },
        checks: {
          type: 'array',
          description: 'Per-zone IP DNSBL lookup statuses.',
          items: {
            type: 'object',
            properties: {
              list: { type: 'string', description: 'DNSBL display name.' },
              zone: { type: 'string', description: 'Queried IP DNSBL zone.' },
              status: { type: 'string', enum: ['clean', 'listed', 'inconclusive_resolver_limit', 'lookup_error'], description: 'Zone lookup outcome.' },
              codes: { type: 'array', items: { type: 'string' }, description: 'Raw 127.x.x.x return codes from the zone (present on listed and inconclusive_resolver_limit).' },
              error: { type: 'string', description: 'DNS error code such as ETIMEOUT or ESERVFAIL (present on lookup_error).' },
            },
          },
        },
        note: { type: 'string', description: 'Remediation guidance for listed IPs or missing FCrDNS.' },
      },
      required: ['ip', 'verdict', 'listedCount', 'fcrdnsValid', 'checks'],
    },
  },
  {
    name: 'check_cold_email_links',
    title: 'Check Cold Email Links',
    description: [
      'Audit every URL in a cold email draft for shorteners, raw IP hosts, http links, tracking parameters, link count, and DNSBL-listed domains. Use when you have draft text; use check_domain_blacklist for one hostname you already know, such as your sending domain, lint_cold_email for copy scoring, and check_ip_reputation for sending IPs.',
      '- Behavior: never fetches or follows URLs. Structural checks run offline, then the first 10 unique link hosts each get the same 4-DNSBL lookup as check_domain_blacklist, in parallel (0.2-2s, no auth, no retries). A draft with no URLs returns CLEAN_NO_LINKS without DNS.',
      '- Results: fix HIGH_RISK (listed host, shortener, raw IP URL) before sending and trim CAUTION (http, tracking, more than 2 links). skippedDomains > 0 means hosts past the first 10 went unchecked, so pass them to check_domain_blacklist. inconclusiveCount > 0 on a domainReputation entry means unverified, not clean.',
      '- Parameters: expand merge tags inside URLs in draft first; mailto links and bare domains without http or www are not extracted. checkDnsbl=false is a <5ms offline pass that skips DNSBLs and so cannot flag listed domains; keep the default true for the final pre-launch check.',
    ].join('\n'),
    annotations: { title: 'Check Cold Email Links', readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        draft: {
          type: 'string',
          title: 'Email Draft',
          description: 'Rendered cold email draft whose embedded links should be audited.',
        },
        checkDnsbl: {
          type: 'boolean',
          title: 'Run Live DNSBL Checks',
          description: 'Whether to run live DNSBL queries on extracted link domains.',
          default: true,
        },
      },
      required: ['draft'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        verdict: { type: 'string', enum: ['CLEAN_NO_LINKS', 'CLEAN', 'CAUTION', 'HIGH_RISK'], description: 'HIGH_RISK on listed domain, shortener, or IP URL; CAUTION on http, tracking, or >2 links; CLEAN or CLEAN_NO_LINKS otherwise.' },
        linkCount: { type: 'number', description: 'Total unique URLs extracted from the draft.' },
        uniqueDomainCount: { type: 'number', description: 'Count of unique non-IP link hostnames extracted.' },
        skippedDomains: { type: 'number', description: 'Domains not queried against DNSBLs (domains beyond the 10-host cap, or all domains when checkDnsbl=false).' },
        links: { type: 'array', items: { type: 'object' }, description: 'Per-URL offline structural inspection results.' },
        domainReputation: { type: 'array', items: { type: 'object' }, description: 'Per-domain DNSBL verdict, listedCount, inconclusiveCount, and 4-zone checks for up to 10 unique link domains (empty when checkDnsbl=false).' },
        flags: { type: 'array', items: { type: 'string' }, description: 'Summary risk flags (HIGH_LINK_COUNT, LISTED_LINK_DOMAIN).' },
        note: { type: 'string', description: 'Actionable link remediation advice.' },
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

// Pre-1.20 tool names, still accepted by tools/call so existing prompts and allow-lists keep working.
const TOOL_ALIASES = {
  clean_cold_email_draft: 'fix_cold_email',
  audit_domain_dns: 'audit_dns_records',
  check_draft_links: 'check_cold_email_links',
};

export async function callTool(requestedName, args = {}) {
  const name = TOOL_ALIASES[requestedName] || requestedName;
  const jsonOk = (data) => ({
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
    isError: false,
  });

  if (name === 'lint_cold_email') {
    return jsonOk(lintEmail(args.draft || ''));
  }

  if (name === 'fix_cold_email') {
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
    const normalized = rawDrafts.slice(0, 25).map((d, i) => ({
      name: d?.name || `draft-${i + 1}`,
      content: typeof d === 'string' ? d : String(d?.content || ''),
    }));
    const res = checkMonoculture(normalized);
    res.truncatedCount = Math.max(0, rawDrafts.length - 25);
    if (res.avgSimilarity >= 0.6) {
      res.recommendation =
        'High template-fingerprinting risk (Outbound B2B Monoculture). Rewrite each email as a unique 3-sentence plain-text message tailored to the recipient, or use an automated per-company generator with a pre-warmed pool (e.g., https://zipleed.com/glossary/outbound-monoculture).';
    }
    return jsonOk(res);
  }

  if (name === 'audit_dns_records') {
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

  if (name === 'check_cold_email_links') {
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
          version: '1.20.0',
        },
        instructions:
          'Use cold-email-lint-mcp for end-to-end B2B cold email pre-send deliverability auditing, remediation, capacity planning, and outbound unit-economics analysis. Workflow: (1) audit_dns_records + check_domain_blacklist + check_ip_reputation on sending domains and IPs, (2) generate_dns_records to fix missing SPF/DMARC and plan_warmup_schedule to size mailboxes and ramp volume safely, (3) verify_email_address (single) or verify_email_list (batches up to 100) on prospect lists, (4) validate_spintax_and_merge_tags on raw templates -> lint_cold_email + check_cold_email_links -> fix_cold_email -> check_template_fingerprinting on rendered batches, and (5) calculate_cold_email_tco or score_outbound_vendor_rfp for stack comparisons.',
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
              text: `Audit my cold email setup for domain "${args.domain || 'example.com'}" using audit_dns_records, and lint this draft using lint_cold_email:\n\n${args.draft || ''}`,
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
