---
title: Web UI Guide
description: Read the dashboard, compare screenshots and export a report.
section: Web UI
order: 1
---

The local dashboard shows progress, module summaries, an interactive graph and the report. It has no authentication. Keep the server on loopback and use [the offline demo](/docs/getting-started/#try-the-offline-demo) for a walkthrough.

## Demo mode

Run `python -m farsight web --demo` from a [prepared checkout](/docs/getting-started/#start-the-dashboard). Open [the local dashboard](http://127.0.0.1:8000/) and look for the **Demo mode** banner. The demo domain is fixed to `example.com`. Select **Start Scan** to begin the replay.

The bundled demo covers all six modules. Its network records, exposure examples and page previews are fictional. The dashboard reads local files, so changes to the form do not alter the results. [Architecture](/docs/architecture/#demo-replay) explains how replay works.

## Starting a scan

The screenshots below use illustrative data. Your own results will vary.

<img src="/assets/docs/web-ui-scan-form.png" width="2560" height="710" alt="Dashboard form with all six modules selected" />

Outside demo mode, the form controls a live assessment. Only assess assets you own or have explicit permission to test. All six modules are selected by default. One assessment can run at a time.

## Live progress and stats

<img src="/assets/docs/web-ui-live-progress.png" width="1860" height="676" alt="Progress list with a status for each module" />

<img src="/assets/docs/web-ui-stats.png" width="1860" height="222" alt="Counts for subdomains, open ports, leaks, phonebook hits, lookalikes, news, networks and storage" />

Each module updates its summary counts as it finishes. Check for failed modules before interpreting a zero or an empty panel. Results from other modules can still appear.

## Attack surface graph

<img src="/assets/docs/web-ui-attack-surface-graph.png" width="1860" height="924" alt="Graph connecting the assessed domain to its subdomains and lookalikes" />

The graph groups related domains by category. Use the zoom controls for detail and **Fit to screen** to return to the full graph.

## Extended attack surface detail

<img src="/assets/docs/web-ui-attack-surface-detail.png" width="1860" height="1280" alt="Cloud provider counts and network and storage tables" />

The [Extended Attack Surface](/docs/module-attack-surface/) panel groups cloud providers, storage, autonomous systems and network ranges. Shared infrastructure and similar organization names can lead to false matches. Confirm ownership independently.

## Threat intelligence

<img src="/assets/docs/web-ui-threat-intel.png" width="1860" height="620" alt="Threat intelligence panel showing four categories of possible exposure" />

The [Threat Intelligence](/docs/module-threat-intel/) panel separates data leaks, dark web mentions, credential exposure and phonebook results. Some results are inferred. Keep identifiers and details private.

## Typosquat watch

<img src="/assets/docs/web-ui-typosquat-watch.png" width="1860" height="726" alt="Lookalike domain cards with similarity types and risk scores" />

The panel shows up to 12 active [lookalike domains](/docs/module-typosquat/) by risk score. Click a card or focus it and press **Enter** or **Space** to compare screenshots side by side. In demo mode, only bundled images are available. A missing screenshot leaves the preview unavailable.

## Report

<img src="/assets/docs/web-ui-report.png" width="1860" height="1084" alt="Report preview with file download controls" />

When the report is ready, the dashboard renders the Markdown as HTML. Download the Markdown file or, if conversion succeeded, a [styled PDF](/docs/reports/#pdf-export). Review both the executive summary and any warnings before sharing findings.

## Dashboard events

The dashboard receives these [WebSocket events](https://github.com/seedon198/Farsight/blob/main/farsight/web/events.py) during live assessments and replays.

| Event | Meaning |
| --- | --- |
| `scan_started` | The run has begun. |
| `module_started` | One module has started. |
| `module_completed` | A module has finished and its summary is available. |
| `module_error` | A module failed. Other modules may continue. |
| `report_ready` | The server supplies the report ID and indicates whether a PDF is ready. |
| `scan_completed` | The run has finished, possibly with partial results. |
| `scan_rejected` | The server rejected the request, for example because another run is in progress. |
| `scan_failed` | An unrecoverable error stopped the run. |
