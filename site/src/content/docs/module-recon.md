---
title: Recon & Asset Discovery
description: Interpret DNS records, email security settings and service summaries.
section: Modules
order: 2
---

Recon summarizes records and observed services for assets in an assessment. The CLI includes it by default alongside [Organization Discovery](/docs/module-org-discovery/).

## DNS and email security

The module reports DNS records including addresses, mail servers and nameservers. It also identifies SPF and DMARC records. SPF describes which senders may send mail on behalf of a domain. DMARC describes how receiving systems should handle messages that fail alignment checks.

A record's presence alone cannot establish whether a policy protects every mail stream. Compare the recorded configuration with the organization's intended policy.

## Subdomains and shared hosting

The subdomain list and service totals answer different questions. Several names can resolve to the same address, as with a shared web host or content delivery network. Farsight can reuse one set of observed services across those names. Repeated rows may represent the same infrastructure.

The [Extended Attack Surface](/docs/module-attack-surface/) panel adds context for cloud addresses and network ownership. A shared provider address does not establish ownership by a particular customer.

## Output shape

This excerpt from the [bundled recording](/docs/web-ui/#demo-mode) shows the distinction between the record text and the flag indicating whether Farsight found it.

```json
{
  "target_domain": "example.com",
  "total_subdomains": 1,
  "email_security": {
    "domain": "example.com",
    "spf": { "found": true, "record": "v=spf1 -all" },
    "dmarc": { "found": true, "record": "v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s" }
  }
}
```

The [report](/docs/reports/) also includes per-domain DNS and service tables. Compare any changes with previous assessments and your internal asset inventory.
