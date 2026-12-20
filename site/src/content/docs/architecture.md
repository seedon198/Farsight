---
title: Architecture
description: How the command line, dashboard and demo produce a Farsight report.
section: Reference
order: 2
---

The CLI and dashboard share six modules and one report writer. The dashboard can also replay a recording using the same progress events as a live assessment.

## The pipeline

Selected modules run in a fixed order. The CLI defaults to Organization Discovery and Recon. The dashboard initially selects all six modules.

1. [Organization Discovery](/docs/module-org-discovery/) collects organization details, related domains and potential acquisitions.
2. [Recon and Asset Discovery](/docs/module-recon/) summarizes DNS records, subdomains, services and email security.
3. [Extended Attack Surface](/docs/module-attack-surface/) uses available organization names and resolved addresses to put network and cloud records in context.
4. [Threat Intelligence](/docs/module-threat-intel/), [Typosquatting Detection](/docs/module-typosquat/) and [News Monitoring](/docs/module-news/) contribute separate sections to the report.

## Two entry points, one report writer

The CLI runs through `farsight/cli/scan.py`. The dashboard uses `farsight/web/orchestrator.py` to stream progress over a WebSocket. If a dashboard module fails, the browser receives a `module_error` event and the remaining modules can continue. A completed run can have partial results.

Both paths use `ReportWriter.generate_report()` in `farsight/modules/report_writer.py`. The writer produces Markdown. Optional [PDF export](/docs/reports/#pdf-export) renders that Markdown as HTML and prints it through Chromium.

## Demo replay

In the [offline demo](/docs/getting-started/#try-the-offline-demo), `farsight/web/replay.py` reads a saved JSON recording. The bundled example lives in `farsight/web/fixtures/demo_scan_example.com.json`. Replay uses the dashboard's event types, summary functions and report writer. The browser displays a **Demo mode** banner and locks the recorded domain.

The bundled example contains synthetic results for all six modules. Screenshot comparisons use images in `farsight/web/fixtures/screenshots/`. If an image is absent, the dashboard reports that it is unavailable. A replay never requests a fresh screenshot from a live site.

## Concurrency and safety

The dashboard's `ScanManager` allows one running assessment per server. A second request receives a `scan_rejected` event. The server defaults to `127.0.0.1` and has no authentication. Keep it on loopback, even when using demo mode.

## Retry, rate limiting, and caching

The shared API client applies per-provider [rate limits](/docs/configuration/) and retries transient failures. These limits belong to Farsight. Providers may have separate quotas and access rules.

The cloud range cache tracks each provider separately and refreshes after 24 hours. An unsuccessful refresh can leave older data in use. The local IntelX cache defaults to six hours. Treat cached data with the same care as exported reports.
