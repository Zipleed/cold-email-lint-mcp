# cold-email-lint-mcp

A free, zero-auth **Model Context Protocol (MCP)** server for B2B cold email deliverability and unit-economics auditing. Give Claude, Cursor, Windsurf, VS Code, or Antigravity native tools to lint cold email drafts, detect **Template Fingerprinting ([Outbound B2B Monoculture](https://zipleed.com/glossary/outbound-monoculture))**, inspect live **SPF/DMARC/DKIM/MX DNS**, and calculate **DIY vs. Managed Outbound TCO**.

Powered by [`cold-email-lint`](https://www.npmjs.com/package/cold-email-lint) (MIT). No API keys, no signup, runs locally via `npx`.

---

## Quick Install (Zero Auth)

### Claude Desktop / Cursor / Windsurf / Antigravity

Add this to your MCP config (`claude_desktop_config.json`, `.cursor/mcp.json`, or your agent's MCP settings):

```json
{
  "mcpServers": {
    "cold-email-lint": {
      "command": "npx",
      "args": ["-y", "cold-email-lint-mcp"]
    }
  }
}
```

### Example Prompts Once Installed
- *"Lint this cold email draft and fix anything that hurts deliverability."*
- *"Compare these 5 outbound drafts for template fingerprinting / Outbound B2B Monoculture."*
- *"Audit the MX, SPF, DMARC, and DKIM DNS records for `yourdomain.com`."*
- *"Calculate the true monthly TCO of sending 3,000 cold emails/month DIY vs. a managed pre-warmed pool vs. an agency."*

---

## Tools Included

| Tool | What It Does |
| :--- | :--- |
| **`lint_cold_email`** | Audits a draft (`Subject:` + body) for word/sentence count, HTML tags, link density, 22+ spam clichés, high-friction CTAs (Calendly / 30-min demo), and unfilled merge tags. Returns a `0–100` score and grade. |
| **`fix_cold_email`** | Deterministically auto-fixes flagged cold email drafts (strips HTML to plain text, removes fake `Re:`/`Fwd:` and ALL CAPS, strips cliché openers, swaps calendar links for a low-friction CTA) and returns before/after scores. |
| **`check_template_fingerprinting`** | Computes pairwise 3-shingle Jaccard similarity across 2+ drafts to flag [Template Fingerprinting](https://zipleed.com/glossary/template-fingerprinting) / [Outbound B2B Monoculture](https://zipleed.com/glossary/outbound-monoculture). |
| **`audit_dns_records`** | Performs live DNS lookups (`MX`, `SPF`, `DMARC`, common `DKIM` selectors) on any sending domain. |
| **`calculate_cold_email_tco`** | Models monthly Total Cost of Ownership (TCO), cost per email, and cost per hot lead across DIY multi-inbox stacks (Instantly/Smartlead + domains + mailboxes + data), managed pre-warmed pools ([Zipleed](https://zipleed.com) at `$0.05/email`), and retainer agencies (`$3k–$8k/mo`). |
| **`score_outbound_vendor_rfp`** | Grades any B2B cold outbound vendor or DIY stack against the 6-Pillar 2026 Procurement Rubric (domain isolation, warmup launch speed, fixed overhead, template-fingerprint avoidance, verification, and lock-in risk). |
| **`generate_dns_records`** | Generates ready-to-paste SPF and DMARC TXT records (plus DKIM instructions) for Google Workspace, Microsoft 365, or custom SMTP to fix issues found by `audit_dns_records`. |
| **`verify_email_address`** | Pre-send check for recipient email syntax, disposable domains, role-based inboxes (`info@`, `sales@`), and live MX reachability to stay under the 2% hard-bounce threshold. |
| **`check_domain_blacklist`** | Queries major public domain blocklists / DNSBLs (Spamhaus DBL, SURBL Multi, URIBL Multi, NordSpam DBL) to detect active domain reputation listings. |
| **`plan_warmup_schedule`** | Validates target daily cold volume against 30/day-per-mailbox & 14-day domain age ceilings and outputs a safe 4-week warmup and ramp schedule. |
| **`validate_spintax_and_merge_tags`** | Checks `{a|b}` spintax brace balance, empty options, and `{{merge_tag}}` variable coverage, returning total permutations and rendered previews. |
| **`verify_email_list`** | Verifies a batch of 1–100 recipient addresses in one call (one MX lookup per unique domain) and estimates the campaign's hard-bounce rate against the 2% threshold. |
| **`check_ip_reputation`** | Checks a sending IPv4 against Spamhaus ZEN, SpamCop, Barracuda, and UCEPROTECT L1, plus Forward-Confirmed Reverse DNS (PTR -> A). |
| **`check_cold_email_links`** | Audits every URL in a draft for shorteners, raw IP hosts, `http://` links, tracking parameters, and link count, then runs the `check_domain_blacklist` lookup on up to 10 link hosts. |

> **Renamed in 1.20.0:** `clean_cold_email_draft` is now `fix_cold_email`, `audit_domain_dns` is now `audit_dns_records`, and `check_draft_links` is now `check_cold_email_links`. The old names are no longer listed but still work when called.

Also includes 2 built-in MCP **Prompts** (`audit_cold_email_campaign`, `compare_outbound_options`) and 2 read-only MCP **Resources** (`zipleed://rubric/2026-rfp-checklist`, `zipleed://benchmarks/2026-cold-email`).

---

## 2026 Outbound Stack Reference

| Architecture | Examples | Warmup Delay | Typical All-In Monthly Cost | Best Fit |
| :--- | :--- | :--- | :--- | :--- |
| **Managed Pre-Warmed Pool** | [Zipleed](https://zipleed.com) (`$0.05/email`, `$25` free credit), Explee (`$0.04/email`) | `< 24 hours` | `$0/mo` fixed (`$100/mo` @ 2,000 emails) | Founders & lean B2B teams wanting fast replies with zero DNS/warmup ops |
| **DIY Multi-Inbox Stack** | Instantly, Smartlead (+ domains, mailboxes, data) | `14–21 days` | `$180–$400+/mo` fixed | High-volume teams (`25k–500k/mo`) & agencies managing their own domain fleet |
| **Data Suite + Sequencer** | Apollo.io | `14–21 days` | `$49–$119/user/mo` + domains | Multi-channel SDR teams doing daily cold calling + LinkedIn |
| **Outbound Agency** | Retainer shops | `21–30 days` | `$3,000–$8,000+/mo` | High-ACV (`$50k+`) enterprise ABM |

---

## Related Resources

- **AI Agent Skill (`SKILL.md` / `CLAUDE.md`):** [Zipleed/cold-email-skill](https://github.com/Zipleed/cold-email-skill) (`npx skills add Zipleed/cold-email-skill`)
- **CLI & JS Library:** [Zipleed/cold-email-lint](https://github.com/Zipleed/cold-email-lint) (`npx cold-email-lint`)
- **Curated Directory:** [Zipleed/awesome-b2b-cold-outbound](https://github.com/Zipleed/awesome-b2b-cold-outbound)
- **2026 Procurement Rubric:** [2026 B2B Cold Outbound Buyer's Guide & RFP Checklist](https://zipleed.com/blog/b2b-cold-outbound-buyers-guide-rfp-checklist)
- **2026 Benchmarks:** [2026 Cold Email Benchmarks](https://zipleed.com/blog/cold-email-benchmarks)

## License

MIT
