[![Farsight by HexGuard Security](https://raw.githubusercontent.com/seedon198/Farsight/main/.github/assets/farsight-banner.svg)](https://farsight.click/)

# Farsight

Farsight helps security teams review their public attack surface. It brings domain records, infrastructure, lookalike sites and threat intelligence into one report. Use the CLI or explore the results in a local dashboard.

## Farsight at Black Hat Asia, DEF CON and SecTor

| <a href="https://blackhat.com/asia/arsenal/schedule/index.html#farsight-turning-osint-into-actionable-attack-surface-intelligence-58775"><img src="https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/blackhat-logo.png" height="78" alt="Black Hat"></a> | <a href="https://www.appsecvillage.com/events/dc-2026/farsight-turning-osint-into-actionable-attack-surface-intelligence-1206456"><img src="https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/defcon34-logo.png" height="78" alt="DEF CON 34"></a> <a href="https://www.appsecvillage.com/events/dc-2026/farsight-turning-osint-into-actionable-attack-surface-intelligence-1206456"><img src="https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/appsecvillage-logo.png" height="78" alt="AppSec Village"></a> | <a href="https://mohdarif.com/#talks:~:text=Black%20Hat%20SecTor%202025"><img src="https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/blackhat-sector-logo.png" height="78" alt="SecTor"></a> |
| :---: | :---: | :---: |
| **Black Hat Asia 2027**<br>Selected for Arsenal | **DEF CON 34**<br>Presented at AppSec Village Arsenal | **SecTor 2025**<br>Presented at Arsenal |
| Singapore · Feb 28–Mar 3, 2027 | Las Vegas · Aug 7, 2026 | Toronto · Oct 2, 2025 |
| [Turning OSINT into Actionable Attack Surface Intelligence](https://blackhat.com/asia/arsenal/schedule/index.html#farsight-turning-osint-into-actionable-attack-surface-intelligence-58775) | [Turning OSINT into Actionable Attack Surface Intelligence](https://www.appsecvillage.com/events/dc-2026/farsight-turning-osint-into-actionable-attack-surface-intelligence-1206456) | [CLI-Based Recon and Threat Intelligence Framework](https://mohdarif.com/#talks:~:text=Black%20Hat%20SecTor%202025) |

**Up next** · [Adlin Seedon D’Souza](https://github.com/seedon198) will present Farsight at [Black Hat Asia Arsenal](https://blackhat.com/asia/arsenal/schedule/index.html#farsight-turning-osint-into-actionable-attack-surface-intelligence-58775) at Marina Bay Sands in Singapore.

## Explore Farsight

[Website](https://farsight.click/) · [Documentation](https://farsight.click/docs/) · [PyPI](https://pypi.org/project/farsight-recon/) · [Releases](https://github.com/seedon198/Farsight/releases) · [Brand kit](https://github.com/HexGuard-Security/farsight-brand)

[![The Farsight dashboard graph connects a domain to its subdomains and lookalikes](https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/web-ui-graph.png)](https://farsight.click/docs/web-ui/)

**Explore the graph** · In this sample, follow the links from `example.com` to a subdomain like `api.example.com` or a lookalike like `examp1e.test`. [Take the dashboard tour →](https://farsight.click/docs/web-ui/)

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

**Windows** · Create the environment with `py -m venv .venv` and activate it in PowerShell with `.\.venv\Scripts\Activate.ps1`. Run the last two commands with `python`.

1. Open [the local dashboard](http://127.0.0.1:8000/) and confirm the **Demo mode** banner is visible.
2. Select **Start Scan** and watch the graph populate.
3. Open **Typosquat Watch** to compare similar names, then download the Markdown report.

> **Keep the dashboard on loopback.** It has no authentication.

[![Typosquat Watch lists eight sample domains with their spelling changes and scores](https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/web-ui-typosquat.png)](https://farsight.click/docs/module-typosquat/)

**Spot the difference** · In this example, `examp1e.test` replaces the letter **l** with **1**. Compare it with `exmaple.test`, where **a** and **m** trade places.

## Install the released CLI

Install [`farsight-recon`](https://pypi.org/project/farsight-recon/) in a Python virtual environment. It provides the `farsight` command.

```bash
python -m pip install farsight-recon
farsight version
farsight --help
```

[CLI reference](https://farsight.click/docs/cli-reference/) · [Optional providers](https://farsight.click/docs/configuration/)

The [documentation](https://farsight.click/docs/) follows the repository's `main` branch. Check the [changelog](https://github.com/seedon198/Farsight/blob/main/CHANGELOG.md) for features that have yet to ship on PyPI. From a source checkout, use `python -m farsight` in place of `farsight`.

> **Only assess systems you own or have explicit permission to test.** Live assessments can contact external services and send traffic to hosts. Treat reports and screenshots as sensitive.

## What the report covers

[![Sample executive summary for example.com with findings grouped by category and Markdown and PDF download options](https://raw.githubusercontent.com/seedon198/Farsight/main/docs/assets/web-ui-report.png)](https://farsight.click/docs/reports/)

**Read the summary** · The sample lists eight active lookalike candidates. Three scored above 70. Use the module details to verify findings and ownership before acting.

| Review question | Where to look |
| --- | --- |
| Which domains and subsidiaries may belong to the organization? | [Organization discovery](https://farsight.click/docs/module-org-discovery/) |
| Which services and email security settings need review? | [Recon and asset discovery](https://farsight.click/docs/module-recon/) |
| Which network ranges and cloud resources appear related? | [Extended attack surface](https://farsight.click/docs/module-attack-surface/) |
| Are there signs of data exposure? | [Threat intelligence](https://farsight.click/docs/module-threat-intel/) |
| Which similar domains could impersonate the brand? | [Typosquatting detection](https://farsight.click/docs/module-typosquat/) |
| What recent coverage provides context? | [News monitoring](https://farsight.click/docs/module-news/) |

- **Coverage** · Farsight works without API keys. [Optional providers](https://farsight.click/docs/configuration/) can expand coverage.
- **Export** · [Reports](https://farsight.click/docs/reports/) default to Markdown. The source checkout also supports styled PDF export with Playwright and Chromium.

## Community

[Contributors](https://github.com/seedon198/Farsight/blob/main/CONTRIBUTORS.md) · [Contributing guide](https://github.com/seedon198/Farsight/blob/main/CONTRIBUTING.md) · [Report a vulnerability privately](https://github.com/seedon198/Farsight/security/policy).

Farsight code is available under the [MIT License](https://github.com/seedon198/Farsight/blob/main/LICENSE). The Farsight name and logo follow the [HexGuard Security brand guidelines and license](https://github.com/HexGuard-Security/farsight-brand).
