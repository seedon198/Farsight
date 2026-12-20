---
title: Threat Intelligence
description: Distinguish reported exposure from inferred matches and reputation scores.
section: Modules
order: 4
---

The [dashboard](/docs/web-ui/#threat-intelligence) separates breach records, dark web mentions, credential exposure and phonebook results. These categories have different levels of evidence. Treat raw records and identifiers as sensitive.

## Reading a finding

- **Data leaks and breaches** can include older records. Check the source, publication date and affected account before opening an incident.
- **Dark web mentions** can include a local comparison with historical breach data. A pattern match alone cannot establish that a current listing exists.
- **Credential exposure** can include inferred domain associations. A domain match does not establish that a specific person's credentials were exposed.
- **Phonebook entries** describe related identifiers. An unavailable source may return no results.

## Email reputation scoring

The reputation score uses signals such as domain age, disposable mail providers and the format of an address. A score is a review priority. It cannot establish that an account was compromised.

| Score | Label |
| --- | --- |
| 70–100 | High risk |
| 40–69 | Medium risk |
| 10–39 | Low risk |
| 0–9 | Good |

## Cached results

The local IntelX cache can reuse earlier results for six hours by default. The [configuration reference](/docs/configuration/#directories) describes where cached data is stored. Review the age of the information when assessing a possible exposure.

## Output shape

This excerpt from the [bundled recording](/docs/web-ui/#demo-mode) shows separate counters for each category.

```json
{
  "target_domain": "example.com",
  "total_leaks": 0,
  "total_dark_web": 0,
  "total_credentials": 0,
  "total_intelx_phonebook": 0
}
```

An empty result does not establish the absence of exposure. Some addresses in the [report](/docs/reports/) are obfuscated, but other identifiers can still appear in plain text.
