# Contributing to Farsight

We welcome bug fixes, tests, documentation and design improvements. Read the [code of conduct](CODE_OF_CONDUCT.md) before you contribute. Please use the [security policy](.github/SECURITY.md) for private disclosures.

## Set up a checkout

Fork [seedon198/Farsight](https://github.com/seedon198/Farsight) and start your branch from `dev`. Open pull requests against `dev`. Keep each change focused so reviewers can test it independently.

## Python and the local dashboard

Use Python 3.11.5 or later. From the repository root, create a virtual environment and install the test and web dependencies.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt -r requirements-web.txt
```

On Windows, use `py -m venv .venv` and activate with `.\.venv\Scripts\Activate.ps1` in PowerShell or `.venv\Scripts\activate.bat` in Command Prompt.

Add tests for changed behavior. Keep type hints consistent with the surrounding code. Run the checks before submitting Python changes.

```bash
ruff format --check farsight/ tests/
ruff check farsight/ tests/
python -m pytest tests/ -v
```

Run `ruff format farsight/ tests/` to apply formatting or `pre-commit install` to enable the repository hooks.

For dashboard or report changes, use `python -m farsight web --demo` to check the synthetic example in your browser. The dashboard and replay share the event types in `farsight/web/events.py`. Verify progress, report rendering and any affected downloads. See the [report guide](https://farsight.click/docs/reports/) for optional PDF dependencies.

## Website and documentation

The public site is an Astro project under `site/`. Documentation lives in `site/src/content/docs/`. Use Node.js 24 and npm.

```bash
cd site
npm ci
npm run dev
```

Check your changes on narrow and wide screens, then stop the development server and run `npm run check` and `npm run build`. Use the [Farsight brand kit](https://github.com/HexGuard-Security/farsight-brand) for logos and design tokens.

## Submit a change

Explain what changed, why and how you tested it. Include screenshots for visual changes where useful. Remove API keys, personal data, private domains and assessment results from logs, recordings, screenshots and fixtures. Keep real assessments out of the bundled demo. Use reserved domains, documentation IP addresses and fictional pages. Strip location and camera metadata from public images and keep attribution in the page text.

For bugs, [open an issue](https://github.com/seedon198/Farsight/issues/new/choose) with the steps to reproduce, operating system, installation method and version. Report vulnerabilities [privately](.github/SECURITY.md).

By contributing code, you agree to license it under the project's [MIT License](LICENSE).
