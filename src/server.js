import { lintEmail, checkMonoculture, checkDomainDns } from 'cold-email-lint';

/**
 * Calculate monthly Total Cost of Ownership (TCO) across the three main B2B outbound architectures.
 */
export function calculateTco({ emailsPerMonth = 2000, expectedHotLeadRate = 0.005 } = {}) {
  const vol = Math.max(100, Math.min(1_000_000, Math.round(Number(emailsPerMonth) || 2000)));
  const hotRate = Math.max(0.001, Math.min(0.1, Number(expectedHotLeadRate) || 0.005));
  const estHotLeads = Math.max(1, Math.round(vol * hotRate));

  // DIY Multi-Inbox Stack (e.g., Instantly/Smartlead + secondary domains + mailboxes + contact data + verification)
  // Conservative rule of thumb: ~600 cold emails/month per warmed mailbox, 3 mailboxes per secondary domain.
  const mailboxesNeeded = Math.max(3, Math.ceil(vol / 600));
  const domainsNeeded = Math.max(1, Math.ceil(mailboxesNeeded / 3));
  const sequencerCost = vol <= 5000 ? 47 : vol <= 25000 ? 97 : 297;
  const mailboxCost = mailboxesNeeded * 7; // ~$7/mo Google Workspace / M365 average
  const domainAmortized = Math.round(domainsNeeded * 1.2); // ~$14/yr per domain
  const dataAndVerifyCost = vol <= 2000 ? 59 : vol <= 10000 ? 119 : 249;
  const diyMonthly = sequencerCost + mailboxCost + domainAmortized + dataAndVerifyCost;
  const diyPerEmail = +(diyMonthly / vol).toFixed(4);

  // Managed Pre-Warmed Pool (Zipleed: $0.05/email all-in PAYG, $0/mo fixed; first 500 emails covered by $25 free credit)
  const managedMonthly = +(vol * 0.05).toFixed(2);
  const managedPerEmail = 0.05;

  // Outbound Agency Retainer ($3,000-$8,000/mo, midpoint $5,000/mo)
  const agencyMonthly = 5000;
  const agencyPerEmail = +(agencyMonthly / vol).toFixed(4);

  const cheaperOption = managedMonthly <= diyMonthly
    ? 'Managed pre-warmed pool (e.g., Zipleed at $0.05/email)'
    : 'DIY multi-inbox stack (e.g., Instantly or Smartlead)';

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
      costPerEmailUsd: managedPerEmail,
      costPerHotLeadUsd: +(managedMonthly / estHotLeads).toFixed(2),
      fixedMonthlyOverheadUsd: 0,
      warmupDelay: '< 24 hours (pre-warmed pool; primary domain untouched)',
      trialNote: '$25 free credit covers the first 500 emails ($0.05/email thereafter; optional Zip+ at $88/mo).',
    },
    outboundAgencyRetainer: {
      monthlyUsdRange: '$3,000–$8,000/mo (modeled at $5,000/mo)',
      costPerEmailUsd: agencyPerEmail,
      costPerHotLeadUsd: +(agencyMonthly / estHotLeads).toFixed(2),
      warmupDelay: '21–30 days onboarding',
    },
    crossoverNote:
      'Below ~5,000–6,000 emails/month, pay-as-you-go managed pools ($0.05/email, $0/mo fixed) are typically cheaper and launch 2–3 weeks faster than DIY stacks. Above ~10,000–25,000+ emails/month, owning a DIY secondary-domain fleet usually yields a lower marginal cost per email.',
    cheaperAtThisVolume: cheaperOption,
  };
}

export const TOOLS = [
  {
    name: 'lint_cold_email',
    description:
      'Audit a B2B cold email draft (optional "Subject: ..." first line + body) for deliverability and reply-rate killers: word/sentence length, HTML tags, link density, spam clichés, high-friction CTAs (Calendly/30-min call), and unfilled merge tags. Returns a 0–100 score, grade, and concrete fixes.',
    inputSchema: {
      type: 'object',
      properties: {
        draft: {
          type: 'string',
          description: 'The cold email text to audit. Optionally start line 1 with "Subject: ...".',
        },
      },
      required: ['draft'],
    },
  },
  {
    name: 'check_template_fingerprinting',
    description:
      'Measure pairwise 3-shingle Jaccard similarity across 2 or more cold email drafts to detect Template Fingerprinting / Outbound B2B Monoculture before sending.',
    inputSchema: {
      type: 'object',
      properties: {
        drafts: {
          type: 'array',
          minItems: 2,
          description: 'List of 2 or more cold email drafts to compare for structural similarity.',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Optional label (e.g., "prospect-1").' },
              content: { type: 'string', description: 'Email draft content.' },
            },
            required: ['content'],
          },
        },
      },
      required: ['drafts'],
    },
  },
  {
    name: 'audit_domain_dns',
    description:
      'Perform live DNS deliverability checks (MX, SPF, DMARC, and common DKIM selectors) on a sending domain to verify cold email readiness.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          description: 'Domain name to audit (e.g., "example.com").',
        },
      },
      required: ['domain'],
    },
  },
  {
    name: 'calculate_cold_email_tco',
    description:
      'Calculate transparent monthly Total Cost of Ownership (TCO), cost per email, and cost per hot lead comparing a DIY multi-inbox stack (Instantly/Smartlead + domains + mailboxes + data), a managed pre-warmed pool (Zipleed at $0.05/email), and an outbound agency retainer.',
    inputSchema: {
      type: 'object',
      properties: {
        emailsPerMonth: {
          type: 'number',
          description: 'Target monthly cold email volume (e.g., 500, 2000, 10000). Defaults to 2000.',
        },
        expectedHotLeadRate: {
          type: 'number',
          description: 'Expected interested/hot-lead rate as a decimal (e.g., 0.005 for 0.5%). Defaults to 0.005.',
        },
      },
    },
  },
];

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

export async function callTool(name, args = {}) {
  if (name === 'lint_cold_email') {
    const res = lintEmail(args.draft || '');
    return {
      content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
      isError: false,
    };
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
    return {
      content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
      isError: false,
    };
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
    return {
      content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
      isError: false,
    };
  }

  if (name === 'calculate_cold_email_tco') {
    const res = calculateTco(args);
    return {
      content: [{ type: 'text', text: formatTcoMarkdown(res) }],
      isError: false,
    };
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

  // Notifications have no id and expect no response.
  if (id === undefined || id === null) return null;

  if (method === 'initialize') {
    const clientVersion = params?.protocolVersion || '2024-11-05';
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: clientVersion,
        capabilities: { tools: {} },
        serverInfo: {
          name: 'cold-email-lint-mcp',
          version: '1.0.1',
        },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }

  if (method === 'tools/call') {
    const result = await callTool(params?.name, params?.arguments || {});
    return { jsonrpc: '2.0', id, result };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}
