---
title: Getting Started
description: Explore a recorded assessment in the dashboard or install the released CLI.
section: Start Here
order: 1
---

Farsight brings organization records, public infrastructure, threat intelligence and lookalike domains into a single report. Use it only for systems you own or have explicit permission to assess. Live assessments can contact third parties and send traffic to hosts.

These guides follow the [main branch](https://github.com/seedon198/Farsight). The [latest release](https://github.com/seedon198/Farsight/releases/latest) on PyPI may have fewer features. See the [changelog](https://github.com/seedon198/Farsight/blob/main/CHANGELOG.md) for the differences.

## Requirements

Use Python 3.11.5 or later and a virtual environment. Choose the source checkout for the current dashboard and offline demo, or install the released command line tool from PyPI.

## Try the offline demo

The source checkout includes a recorded `example.com` assessment and screenshots. Once the dependencies are installed, the demo can replay the recording without API keys or a live assessment.

### macOS and Linux

```bash
git clone https://github.com/seedon198/Farsight.git
cd Farsight
python3 -m venv .venv
source .venv/bin/activate
```

### Windows PowerShell

```powershell
git clone https://github.com/seedon198/Farsight.git
cd Farsight
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Start the dashboard

Run these commands in the activated environment on any platform.

```bash
python -m pip install -r requirements-web.txt
python -m farsight web --demo
```

1. Open [the dashboard](http://127.0.0.1:8000/) and confirm the **Demo mode** banner is visible. The recording sets the domain automatically.
2. Select **Start Scan** to replay the six modules. Watch the graph and summary counts update.
3. Select a card in Typosquat Watch to compare recorded screenshots. Download the [Markdown report](/docs/reports/) once the replay finishes.

The [dashboard](/docs/web-ui/) has no authentication. Keep it on loopback. Stop the server with `Ctrl+C`.

## Install

For the released CLI, install [`farsight-recon`](https://pypi.org/project/farsight-recon/) in a fresh virtual environment outside the source checkout.

```bash
python -m pip install farsight-recon
farsight version
farsight --help
```

Poetry users can add the dependency with `poetry add farsight-recon`. From a source checkout, use `python -m farsight` in place of `farsight`.

## Adding API keys (optional)

Farsight works without API keys. [Configuration and API keys](/docs/configuration/) lists supported providers and explains how local settings work. Keep `.env`, reports and screenshots private.

## Where to go next

- See the [CLI reference](/docs/cli-reference/) for commands and output options.
- Read [Architecture](/docs/architecture/) to see how the modules share data.
- Browse [organization discovery](/docs/module-org-discovery/), [asset discovery](/docs/module-recon/), [extended attack surface](/docs/module-attack-surface/), [threat intelligence](/docs/module-threat-intel/), [typosquatting detection](/docs/module-typosquat/) and [news monitoring](/docs/module-news/).
- Check [troubleshooting](/docs/faq/) for common installation and report questions.
