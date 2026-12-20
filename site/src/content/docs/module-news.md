---
title: News Monitoring
description: Read recent coverage and recognize placeholder articles.
section: Modules
order: 6
---

News Monitoring collects articles from Google News through the `gnews` library. [Organization Discovery](/docs/module-org-discovery/) also uses headlines as possible evidence of acquisitions.

## Article details

The [report](/docs/reports/) lists titles, dates, snippets and links. The module sorts articles by date and limits the number returned. The default limit is ten articles. Always check the date and original publisher before citing a story.

## Placeholder data

If the `gnews` library is missing, the fallback can generate up to five **fictional articles** with template titles and randomized dates. The dashboard displays a warning if the library is unavailable. Ignore placeholder news and any conclusions based on it. Check the original publisher when reviewing acquisition records.

The offline demo contains a saved snapshot. Its dates and headlines describe the recording, regardless of when you replay it.

## Output shape

This excerpt from the [bundled recording](/docs/web-ui/#demo-mode) shows the coverage period and returned article count.

```json
{
  "target": "example.com",
  "days_monitored": 30,
  "total_articles": 6
}
```
