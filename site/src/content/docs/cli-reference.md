---
title: CLI Reference
description: Command line options in the current Farsight source checkout.
section: Reference
order: 1
---

Use `farsight --help` to check the commands in your installed version. These tables describe the current [source checkout](/docs/getting-started/). From a checkout, use `python -m farsight` in place of `farsight`.

## `farsight scan`

Live assessments can send traffic to hosts. Only assess systems you own or have explicit permission to test. For a recorded walkthrough, see [demo mode](/docs/web-ui/#demo-mode).

<div class="cast-player" data-src="/assets/docs/casts/scan-help.cast" data-cols="84" data-rows="30"></div>

### Report and display options

| Flag | Default | Description |
| --- | --- | --- |
| `--output`, `-o` | `./report.md` | Output path. Keep the Markdown extension to retain the source report. |
| `--pdf` | `false` | Also request a [styled PDF](/docs/reports/#pdf-export). Requires Playwright and Chromium. |
| `--verbose`, `-v` | `false` | Show progress, module summaries and additional logs. |
| `--force`, `-f` | `false` | Allow overwriting the specified output file. |

### Module options

The CLI includes Organization Discovery and Recon by default. An explicit module list replaces the selection. The all-modules option takes precedence over an explicit list.

| Flag | Description |
| --- | --- |
| `--modules`, `-m` | Explicit list of modules |
| `--all` | All six modules |
| `--news` | [News Monitoring](/docs/module-news/) |
| `--typosquat` | [Typosquatting Detection](/docs/module-typosquat/) |
| `--threat-intel`, `-t` | [Threat Intelligence](/docs/module-threat-intel/) |
| `--attack-surface`, `-a` | [Extended Attack Surface](/docs/module-attack-surface/) |

### Other parameters

| Parameter | Default | Meaning |
| --- | --- | --- |
| `domain` | Required | Domain in scope for the assessment |
| `--depth`, `-d` | `1` | Assessment depth |
| `--timeout` | `30` | Request timeout in seconds |
| `--concurrency`, `-c` | `10` | Maximum concurrent requests |

## `farsight web`

The [dashboard](/docs/web-ui/) requires optional dependencies. If these are missing, the command displays installation instructions. Follow [Getting Started](/docs/getting-started/#try-the-offline-demo) to install them and replay the bundled example.

| Flag | Default | Description |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Bind address. Keep the server on loopback because the dashboard has no authentication. |
| `--port`, `-p` | `8000` | Local port |
| `--open-browser` / `--no-browser` | Open | Launch the browser automatically or leave it closed |
| `--demo` | `false` | Replay a recording in the dashboard |
| `--fixture` | Bundled `example.com` recording | Path to a saved JSON recording for demo mode |
| `--verbose`, `-v` | `false` | Show additional progress logs in the terminal |

```bash
python -m farsight web --demo
```

<div class="cast-player" data-src="/assets/docs/casts/web-startup.cast" data-cols="84" data-rows="12"></div>

## `farsight version`

Prints the installed version and exits. Include the commit as well when reporting a problem with a source checkout.
