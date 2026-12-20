---
title: FAQ & Troubleshooting
description: Common questions about installation, the offline demo and report quality.
section: Help
order: 1
---

## Why does a command differ from the documentation?

These guides follow [the source repository](https://github.com/seedon198/Farsight). The published package can lag behind `main`. Use `farsight version`, check the installed command's `--help` output and compare it with the [release notes](https://github.com/seedon198/Farsight/releases). The [changelog](https://github.com/seedon198/Farsight/blob/main/CHANGELOG.md) separates unreleased changes from published versions.

## Why does Windows report missing modules after installation?

Inside your activated virtual environment, use `python -m pip` for package installation and `python -m farsight` to run the tool. The `python3` alias can point to a different interpreter on Windows. See [Getting Started](/docs/getting-started/) for the PowerShell commands.

## Do I need API keys?

No. The bundled demo uses fictional data. In live assessments, [optional providers](/docs/configuration/) affect coverage. Treat an empty panel as an absence of results. Missing data, unavailable providers and partial failures can all leave it empty.

## Why does the demo keep showing example.com?

The bundled example sets the domain and determines the available results. A **Demo mode** banner identifies the replay. The [dashboard guide](/docs/web-ui/#demo-mode) explains how saved screenshots and reports work.

## Why does the dashboard say a scan is already running?

The server handles one assessment at a time, including replays. Wait for the current run to finish before starting another. See [Concurrency and safety](/docs/architecture/#concurrency-and-safety).

## Can I share the dashboard over my network?

Keep the dashboard on loopback. It has no authentication. Anyone who can reach it may be able to see sensitive information. For a presentation, share a window showing the [bundled demo](/docs/getting-started/#try-the-offline-demo).

## Why is a screenshot missing?

The demo only shows images bundled with the demo. The dashboard has no live fallback for missing demo images. Outside demo mode, screenshots require Playwright and Chromium, and a page may still be unavailable.

## Why is Download PDF missing?

The current source checkout renders tables through Chromium. The PDF download appears only if conversion succeeds. Check the [PDF export requirements](/docs/reports/#pdf-export) or use the Markdown download. Older releases use a different PDF renderer and may show raw Markdown tables.

## Can I trust every news or exposure result?

Check the original sources. The [news module](/docs/module-news/) can produce placeholder articles if its library is missing. [Threat intelligence](/docs/module-threat-intel/) can include inferred matches, and infrastructure may be shared by unrelated organizations. Verify any finding before acting on it.

## Where can I report a problem?

[Open a GitHub issue](https://github.com/seedon198/Farsight/issues/new/choose) with the version, steps to reproduce and redacted error details. For vulnerabilities, use the [private reporting process](https://github.com/seedon198/Farsight/security/policy).
