---
title: Organization Discovery
description: Read organization records, domain relationships and possible acquisitions.
section: Modules
order: 1
---

Organization Discovery groups the registration and ownership clues for a domain. The CLI includes it by default alongside [Recon and Asset Discovery](/docs/module-recon/).

## Organization records

The report brings together WHOIS registration data, certificate transparency records and available passive DNS information. WHOIS fields can be missing, redacted or associated with a registrar. A certificate is evidence that a hostname appeared on that certificate at a point in time. Ownership may have changed since then.

## Acquisition discovery

Farsight can include relationships from Wikidata, news coverage and optional Crunchbase data. Each acquisition record can carry a source, relationship, candidate domain and confidence level.

| Source | What to check |
| --- | --- |
| Wikidata | Whether the parent or subsidiary relationship still applies |
| News | Whether a reported acquisition closed and which legal entity it concerns |
| Crunchbase | Whether the organization record matches the entity under review |

Treat a name inferred from a headline as a lead. Confirm it with an authoritative record before adding it to an inventory.

## Domain vs. subdomain classification

A subdomain sits under the assessed domain, such as `www.example.com` under `example.com`. A related domain has a separate name and may be independently owned. A relationship in the report does not expand the authorized scope of an assessment.

## Output shape

This excerpt from the [bundled recording](/docs/web-ui/#demo-mode) shows how Farsight separates those counts.

```json
{
  "target_domain": "example.com",
  "total_related_domains": 0,
  "total_subdomains": 1,
  "total_acquisitions": 0
}
```

The [Extended Attack Surface](/docs/module-attack-surface/) module can reuse organization and subsidiary names. See [Architecture](/docs/architecture/) for the full sequence.
