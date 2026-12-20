---
title: Reports
description: What a generated Markdown or PDF report contains.
section: Reference
order: 4
---

The CLI and local dashboard use the same report writer. A Markdown report contains an executive summary followed by details for the modules that returned results. PDF export is optional.

Review the report for sensitive data before sharing it. Some email addresses are obfuscated, but reports can still contain identifiable information and internal details.

## Report structure

The report follows the module order, with a summary at the top.

1. **Header** - target domain, scan date, depth, and which modules ran
2. **Executive Summary** - domain/subdomain counts, open port count, email security posture, and a bullet list of notable findings (leaks, phonebook hits, typosquats) pulled to the top so a reader doesn't have to dig for them
3. **Organization & Domain Discovery** - WHOIS block, related domains, certificate-transparency domains, acquisitions table (org / relationship / domain / source / confidence) · See [Organization Discovery](/docs/module-org-discovery/)
4. **Reconnaissance & Asset Discovery** - DNS records per domain, subdomains list, port-scan summary and per-domain open-port tables, email security status and recommendations · See [Recon & Asset Discovery](/docs/module-recon/)
5. **Extended Attack Surface** - ASNs table, netblocks table (cloud-tagged), cloud-provider exposure counts, exposed buckets table, per-engine result counts · See [Extended Attack Surface](/docs/module-attack-surface/)
6. **Threat Intelligence** - leaks table, dark-web mentions table, exposed credentials table, IntelX phonebook table, email-reputation table · See [Threat Intelligence](/docs/module-threat-intel/)
7. **Typosquatting Analysis** - domain / type / status / risk score / DNS-active table · See [Typosquatting Detection](/docs/module-typosquat/)
8. **News Monitoring** - per-article title, date, snippet, link · See [News Monitoring](/docs/module-news/)
9. **Footer** - generator version and timestamp, informational-purposes disclaimer

## Truncation limits

The Markdown report limits the number of entries displayed in each list.

| List | Cap |
|---|---|
| Related domains | 50 |
| Certificate-transparency domains | 20 |
| Acquisitions | 30 |
| Subdomains | 100 |
| ASNs | 30 |
| Netblocks | 50 |
| Exposed buckets | 30 |

## PDF export

The current source checkout converts Markdown to HTML with table support. Playwright then uses Chromium to print the styled document, including a cover and table of contents. This differs from the older renderer in the 2.0.0 release.

From the root of a [source checkout](/docs/getting-started/#try-the-offline-demo), install the optional dependencies in your activated Python environment.

```bash
python -m pip install -r requirements-screenshot.txt
python -m playwright install chromium
```

The CLI's `--pdf` option requests a PDF alongside the Markdown report. Keep the output path ending in `.md` to retain both files. Using a `.pdf` output path directly can cause the PDF to replace the Markdown at the same path.

The [dashboard](/docs/web-ui/#report) offers **Download PDF** only when conversion succeeds. If Playwright or its browser is missing, the Markdown report is still available.

## Output location

The CLI defaults to `./report.md` in the current working directory. The dashboard creates timestamped reports in `reports/<domain>/` relative to the directory containing the `farsight` package. See [Directories](/docs/configuration/#directories) for details.
