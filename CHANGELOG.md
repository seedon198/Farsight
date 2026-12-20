# Changelog

All notable changes to this project are documented here. Format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Extended Attack Surface results in the CLI, dashboard and reports.
- Acquisition and subsidiary information in Organization Discovery.
- Dashboard graph controls, side-by-side screenshot comparisons and bundled demo images.
- A documentation site at [farsight.click/docs](https://farsight.click/docs/) and a [Farsight brand kit](https://github.com/HexGuard-Security/farsight-brand).

### Changed
- Replaced the offline demo’s captured results and website screenshots with synthetic examples.
- Updated the project identity across the website, dashboard, reports and README.
- Raised the minimum Python version for source installations to 3.11.5 to support patched dependencies. The published 2.0.0 release is unchanged.
- Bundled dashboard fonts for offline use and removed the unused ReportLab dependency.
- Updated CI, package metadata and documentation checks.
- Added the Black Hat Asia 2027 Arsenal selection to the conference history.
- PDF export now uses Playwright and Chromium for styled tables and a table of contents. The CLI supports a separate `--pdf` flag.

### Fixed
- Demo replay fills in its domain automatically and uses local screenshots.
- Typosquatting scores stay within 0–100 and content comparison uses the assessed site's text.
- Blank provider keys count as unconfigured. Transient network failures and slow data sources are handled separately.

## [2.0.0] - 2026-07-16

Stable release, superseding the 2.0.0-beta.1/beta.2 pre-releases below. First version published to PyPI (`pip install farsight-recon`).

### Added
- Local-first web UI (`python -m farsight web`): live WebSocket-driven scan progress, stat tiles, attack-surface graph, typosquat risk panel, and an in-browser report with Markdown/PDF download. No authentication - binds to `127.0.0.1` by default.
- Offline replay/demo mode (`farsight web --demo`) that replays a pre-captured scan fixture with zero network calls - a safety net for presenting on unreliable networks. Capture your own fixture with `scripts/capture_demo_fixture.py`.
- `masscan`-backed bulk port discovery (`MasscanScanner`) with an asyncio fallback, wired into `Recon.scan()`, with bounded outer concurrency to prevent fan-out exhaustion.
- IntelX Phonebook check added to the threat intelligence module, with local caching of IntelX search results to avoid spending duplicate credits on repeat lookups.
- Full IntelX/threat-intel details and Phonebook results surfaced in the web dashboard.
- Screenshot capture module for discovered domains, with graceful fallback when Playwright isn't installed.
- Windows added to the CI test matrix (previously `ubuntu-latest` only); pytest suite wired into CI.
- CI security gates: Gitleaks secret scanning, `pip-audit`, and CodeQL on every PR; linting/formatting switched to Ruff.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR templates, `.env.example`, `.pre-commit-config.yaml`.
- Published to PyPI as `farsight-recon` via GitHub Actions Trusted Publishing (OIDC, no stored API token); `pip install farsight-recon` / `poetry add farsight-recon`.
- `.github/FUNDING.yml` to enable the GitHub Sponsors button on the repo.

### Changed
- Subdomain enumeration reworked: certificate transparency, brute force, permutation, scraping, and API-based techniques, with depth-scaled result caps and early termination once enough results are found.
- Port scanning now runs against every discovered subdomain, not just the primary domain; domain-vs-subdomain classification fixed so related domains aren't misclassified as subdomains.
- CLI output switched from box-drawn tables to a minimalist, borderless table format; emojis removed for more professional/scriptable output.

### Fixed
- Crash on Windows: `python -m farsight scan --verbose` (and any encode error during report generation) raised an uncaught `UnicodeEncodeError` on non-UTF-8 consoles (the Windows default), sometimes after a full successful scan, leaving a 0-byte report. Console I/O and report file I/O now force UTF-8.
- Generated reports could contradict themselves: the executive summary and the detailed Email Security section read two different, unsynchronized data shapes for SPF/DMARC status. Both now read the same data.
- NS records always rendered as `N/A` in reports (renderer had no case for the `NS` record type).
- Duplicate `### DNS Records` heading in generated reports.
- Raw ANSI color codes leaking into piped/non-terminal output instead of only coloring real terminals.
- IntelX API endpoint corrected for free-tier keys; fixed a result date-parsing crash and an incorrect `await` on synchronous IntelX result processing.
- `dnstwist` integration fixed to use the current `Fuzzer` API, restoring typosquat detection.
- Report writer crash when WHOIS data contained raw `datetime` objects.
- Critical `typer`/`click` incompatibility that broke the CLI; `click` pinned to `<8.3`.
- README images (logo, conference banners, demo GIF, web UI screenshots) used repo-relative paths that rendered fine on GitHub but were broken on the PyPI project page; switched to absolute `raw.githubusercontent.com` URLs.
- HTTP `User-Agent` sent by the tool advertised a stale version and the old lowercase repo URL; now derived from `__version__` and points at the correct-cased `github.com/seedon198/Farsight`.
- PyPI project page's "Homepage" link pointed at GitHub instead of the project site; now points to `farsight.click` (GitHub is still linked as "Repository").

### Security
- Patched 36 Dependabot advisories; bumped `dnspython` to `>=2.6.1` to fix the TuDoor DoS CVE; dropped EOL Python 3.9 support.

## [2.0.0-beta.2] - 2026-07-16

### Fixed
- README images (logo, conference banners, demo GIF, web UI screenshots) used repo-relative paths that rendered fine on GitHub but were broken on the PyPI project page; switched to absolute `raw.githubusercontent.com` URLs.
- HTTP `User-Agent` sent by the tool advertised a stale version (`0.1.0`) and the old lowercase repo URL; now derived from `__version__` and points at the correct-cased `github.com/seedon198/Farsight`.
- PyPI project page's "Homepage" link pointed at GitHub instead of the project site; now points to `farsight.click` (GitHub is still linked as "Repository").

## [2.0.0-beta.1] - 2026-07-16

### Added
- Local-first web UI (`python -m farsight web`): live WebSocket-driven scan progress, stat tiles, attack-surface graph, typosquat risk panel, and an in-browser report with Markdown/PDF download. No authentication - binds to `127.0.0.1` by default.
- Offline replay/demo mode (`farsight web --demo`) that replays a pre-captured scan fixture with zero network calls - a safety net for presenting on unreliable networks. Capture your own fixture with `scripts/capture_demo_fixture.py`.
- `masscan`-backed bulk port discovery (`MasscanScanner`) with an asyncio fallback, wired into `Recon.scan()`, with bounded outer concurrency to prevent fan-out exhaustion.
- IntelX Phonebook check added to the threat intelligence module, with local caching of IntelX search results to avoid spending duplicate credits on repeat lookups.
- Full IntelX/threat-intel details and Phonebook results surfaced in the web dashboard.
- Screenshot capture module for discovered domains, with graceful fallback when Playwright isn't installed.
- Windows added to the CI test matrix (previously `ubuntu-latest` only); pytest suite wired into CI.
- CI security gates: Gitleaks secret scanning, `pip-audit`, and CodeQL on every PR; linting/formatting switched to Ruff.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR templates, `.env.example`, `.pre-commit-config.yaml`.

### Changed
- Subdomain enumeration reworked: certificate transparency, brute force, permutation, scraping, and API-based techniques, with depth-scaled result caps and early termination once enough results are found.
- Port scanning now runs against every discovered subdomain, not just the primary domain; domain-vs-subdomain classification fixed so related domains aren't misclassified as subdomains.
- CLI output switched from box-drawn tables to a minimalist, borderless table format; emojis removed for more professional/scriptable output.

### Fixed
- Crash on Windows: `python -m farsight scan --verbose` (and any encode error during report generation) raised an uncaught `UnicodeEncodeError` on non-UTF-8 consoles (the Windows default), sometimes after a full successful scan, leaving a 0-byte report. Console I/O and report file I/O now force UTF-8.
- Generated reports could contradict themselves: the executive summary and the detailed Email Security section read two different, unsynchronized data shapes for SPF/DMARC status. Both now read the same data.
- NS records always rendered as `N/A` in reports (renderer had no case for the `NS` record type).
- Duplicate `### DNS Records` heading in generated reports.
- Raw ANSI color codes leaking into piped/non-terminal output instead of only coloring real terminals.
- IntelX API endpoint corrected for free-tier keys; fixed a result date-parsing crash and an incorrect `await` on synchronous IntelX result processing.
- `dnstwist` integration fixed to use the current `Fuzzer` API, restoring typosquat detection.
- Report writer crash when WHOIS data contained raw `datetime` objects.
- Critical `typer`/`click` incompatibility that broke the CLI; `click` pinned to `<8.3`.

### Security
- Patched 36 Dependabot advisories; bumped `dnspython` to `>=2.6.1` to fix the TuDoor DoS CVE; dropped EOL Python 3.9 support.

## [0.1.0] - 2025-05-17

Initial release: organization discovery (WHOIS, certificate transparency, passive DNS), reconnaissance (DNS enumeration, subdomain discovery, port scanning), threat intelligence (leak/credential/dark-web checks), typosquatting detection, news monitoring, and Markdown/PDF report generation. API-optional throughout.
