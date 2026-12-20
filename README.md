[![Farsight by HexGuard Security](https://raw.githubusercontent.com/seedon198/Farsight/main/.github/assets/farsight-banner.svg)](https://farsight.click/)

# Farsight

Farsight helps security teams review their public attack surface. It brings domain records, infrastructure, lookalike sites and threat intelligence into one report. Work in the terminal or follow the results in a local dashboard.

[Website](https://farsight.click/) · [Documentation](https://farsight.click/docs/) · [PyPI](https://pypi.org/project/farsight-recon/) · [Releases](https://github.com/seedon198/Farsight/releases) · [Brand kit](https://github.com/HexGuard-Security/farsight-brand)

> **Selected for Black Hat Asia 2027 Arsenal**
>
> [Adlin Seedon D'Souza](https://github.com/seedon198) will present [Farsight: Turning OSINT into Actionable Attack Surface Intelligence](https://blackhat.com/asia/arsenal/schedule/index.html#farsight-turning-osint-into-actionable-attack-surface-intelligence-58775) at Marina Bay Sands, Singapore. The conference runs February 28–March 3, 2027.

## Try the offline demo

Explore a fictional assessment of `example.com` with synthetic results and screenshots. The demo needs no API keys or live scan. From a fresh checkout, use Python 3.11.5 or later in a virtual environment.

```bash
git clone https://github.com/seedon198/Farsight.git
cd Farsight
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-web.txt
python -m farsight web --demo
```

On Windows, create the environment with `py -m venv .venv` and activate it in PowerShell with `.\.venv\Scripts\Activate.ps1`. Run the last two commands with `python`.

Open [the local dashboard](http://127.0.0.1:8000/), check for the **Demo mode** banner and select **Start Scan** to run the offline demo. Watch the graph populate, compare lookalike domains and download the Markdown report. The dashboard has no authentication. Keep it on loopback.

[![The Farsight dashboard graph connects a domain to its subdomains and lookalikes](https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/web-ui-graph.png)](https://farsight.click/docs/web-ui/)

Dashboard previews use illustrative data. [Dashboard tour](https://farsight.click/docs/web-ui/) · [Lookalike comparison](https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/web-ui-typosquat.png) · [Report preview](https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/web-ui-report.png) · [CLI reference](https://farsight.click/docs/cli-reference/)

## Install the released CLI

Install [`farsight-recon`](https://pypi.org/project/farsight-recon/) in a Python virtual environment. It provides the `farsight` command.

```bash
python -m pip install farsight-recon
farsight version
farsight --help
```

The [documentation](https://farsight.click/docs/) follows the repository's `main` branch. Check the [changelog](https://github.com/seedon198/Farsight/blob/main/CHANGELOG.md) for features that have yet to ship on PyPI. From a source checkout, use `python -m farsight` in place of `farsight`.

**Only assess systems you own or have explicit permission to test.** Live assessments can contact external services and send traffic to hosts. Treat reports and screenshots as sensitive.

## What the report covers

| Review question | Where to look |
| --- | --- |
| Which domains and subsidiaries may belong to the organization? | [Organization discovery](https://farsight.click/docs/module-org-discovery/) |
| Which services and email security settings need review? | [Recon and asset discovery](https://farsight.click/docs/module-recon/) |
| Which network ranges and cloud resources appear related? | [Extended attack surface](https://farsight.click/docs/module-attack-surface/) |
| Are there signs of data exposure? | [Threat intelligence](https://farsight.click/docs/module-threat-intel/) |
| Which similar domains could impersonate the brand? | [Typosquatting detection](https://farsight.click/docs/module-typosquat/) |
| What recent coverage provides context? | [News monitoring](https://farsight.click/docs/module-news/) |

Farsight works without API keys. [Optional providers](https://farsight.click/docs/configuration/) affect coverage. Confirm ownership and findings before acting on them. [Reports](https://farsight.click/docs/reports/) include an executive summary and details for each module. Markdown is the default format. The source checkout also supports styled PDF export with Playwright and Chromium.

## Past presentations

- **DEF CON 34 · AppSec Village** · Las Vegas, August 7, 2026 · [Turning OSINT into Actionable Attack Surface Intelligence](https://www.appsecvillage.com/events/dc-2026/farsight-turning-osint-into-actionable-attack-surface-intelligence-1206456)
- **SecTor 2025 · Arsenal** · Toronto, October 2, 2025 · [CLI-Based Recon and Threat Intelligence Framework](https://mohdarif.com/#talks)

## Community

Meet the [contributors](https://github.com/seedon198/Farsight/blob/main/CONTRIBUTORS.md), read the [contributing guide](https://github.com/seedon198/Farsight/blob/main/CONTRIBUTING.md) or [report a vulnerability privately](https://github.com/seedon198/Farsight/security/policy).

Farsight code is available under the [MIT License](https://github.com/seedon198/Farsight/blob/main/LICENSE). The Farsight name and logo follow the [HexGuard Security brand guidelines and license](https://github.com/HexGuard-Security/farsight-brand).
