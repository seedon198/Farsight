---
title: Typosquatting Detection
description: Compare similar domain names, website content and risk scores.
section: Modules
order: 5
---

Typosquatting Detection groups domains that resemble the assessed name. A close spelling match can be a defensive registration, an unrelated business or an attempt to impersonate a brand. Review the context before treating any result as malicious.

## Candidate generation

Farsight uses [dnstwist](https://github.com/elceef/dnstwist) or a built-in fallback to model common changes to a domain name. Examples include a missing character, a digit that resembles a letter or a different domain suffix. The candidate count includes generated names that may have no activity.

## Comparing content

The source version measures how much distinctive vocabulary from the assessed site also appears on a candidate page. This is separate from spelling similarity. A content score of zero can mean that one of the pages was unavailable.

[Typosquat Watch](/docs/web-ui/#typosquat-watch) shows up to 12 active candidates ordered by risk. Select a card to compare the available screenshots. The offline demo uses saved images.

## Risk scoring

The score combines signals from the name, page content and observed services. The maximum is 100. An active mail or web service can raise the score even for a legitimate site.

| Signal | Contribution |
| --- | --- |
| Domain spelling similarity | Up to 50 points |
| Mail exchange record | 15 points |
| Web service | 10 points |
| Page vocabulary overlap | Up to 10 points |
| Type of spelling change | Up to 10 points |

A close spelling match can appear below the configured score threshold. Use the score to prioritize review and verify the relationship independently.

## Output shape

This excerpt from the [bundled recording](/docs/web-ui/#demo-mode) illustrates why the number of generated names, the active count and the number of visible cards can differ.

```json
{
  "target_domain": "example.com",
  "total_generated": 1971,
  "total_active": 84,
  "similarity_threshold": 80
}
```

The [report](/docs/reports/) includes candidate names, change types, status and scores.
