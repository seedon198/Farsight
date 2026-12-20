---
title: Extended Attack Surface
description: Interpret network ownership, cloud provider and storage records.
section: Modules
order: 3
---

The [dashboard](/docs/web-ui/#extended-attack-surface-detail) and [report](/docs/reports/) group network and cloud records that may be related to an organization. These associations need review. Organizations with similar names and shared hosting providers can produce false matches.

## Inputs from earlier modules

[Organization Discovery](/docs/module-org-discovery/) supplies organization names and possible subsidiaries. [Recon and Asset Discovery](/docs/module-recon/) supplies addresses associated with DNS records. The module can use whichever inputs are available.

## Reading the results

| Field | What it represents | Limitation |
| --- | --- | --- |
| Autonomous system number (ASN) | An identifier for a network that exchanges routing information | The network operator may be a service provider. |
| Netblock | A range of addresses associated with a network | The organization may use only part of a range. |
| Cloud provider | An address matched a published AWS, Azure or Google Cloud range | A range identifies a provider, without identifying the customer account. |
| Storage | A reported association with a storage bucket | A name match alone cannot establish ownership or the sensitivity of its contents. |

Farsight caches provider IP ranges independently and refreshes them after 24 hours. If a refresh fails, earlier data may still be in use. External results also depend on [provider availability](/docs/configuration/).

## Output shape

The [bundled demo](/docs/web-ui/#demo-mode) includes this module. The recording contains empty network and storage results, so seeing zeros in these tables is expected.

```json
{
  "target": "example.com",
  "total_asns": 0,
  "total_netblocks": 0,
  "total_exposed_buckets": 0
}
```

For live reports, an empty panel can also reflect incomplete data or an unavailable source. Check module status before drawing conclusions.
