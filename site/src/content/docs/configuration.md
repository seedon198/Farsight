---
title: Configuration & API Keys
description: Optional providers, local settings and where Farsight stores data.
section: Reference
order: 3
---

Farsight works without API keys. The [offline demo](/docs/getting-started/#try-the-offline-demo) uses synthetic data and requires no provider accounts.

## .env loading

The source checkout includes an [example environment file](https://github.com/seedon198/Farsight/blob/main/.env.example). Farsight looks for `.env` in the current working directory and then its parents. Existing environment variables take precedence. Blank keys count as unconfigured.

Keep secrets out of version control, logs, presentation slides and issue attachments. If a key becomes public, revoke it with the provider.

## API keys

These optional integrations are listed in [`farsight/config.py`](https://github.com/seedon198/Farsight/blob/main/farsight/config.py). Provider availability, terms and quotas vary by account. A configured key does not guarantee results.

| Provider | Environment variable |
| --- | --- |
| Censys | `FARSIGHT_CENSYS_API_KEY` |
| Crunchbase | `FARSIGHT_CRUNCHBASE_API_KEY` |
| FullHunt | `FARSIGHT_FULLHUNT_API_KEY` |
| GrayHatWarfare | `FARSIGHT_GRAYHATWARFARE_API_KEY` |
| IntelX | `FARSIGHT_INTELX_API_KEY` |
| LeakPeek | `FARSIGHT_LEAKPEEK_API_KEY` |
| Netlas | `FARSIGHT_NETLAS_API_KEY` |
| Onyphe | `FARSIGHT_ONYPHE_API_KEY` |
| SecurityTrails | `FARSIGHT_SECURITYTRAILS_API_KEY` |
| Shodan | `FARSIGHT_SHODAN_API_KEY` |
| VirusTotal | `FARSIGHT_VIRUSTOTAL_API_KEY` |
| ZoomEye | `FARSIGHT_ZOOMEYE_API_KEY` |

## Rate limits (requests per minute)

The shared API client uses local limits from `DEFAULT_CONFIG`. Check your provider's terms separately. These values describe the client and can differ from subscription limits.

| Provider | Requests per minute |
| --- | --- |
| Shodan | 60 |
| Censys | 120 |
| VirusTotal | 4 |
| Crunchbase | 30 |
| GrayHatWarfare | 30 |
| FullHunt | 30 |
| Netlas | 60 |
| ZoomEye | 30 |
| Onyphe | 30 |
| Default | 60 |

## Tunable settings

The full defaults live in `DEFAULT_CONFIG`. The [CLI reference](/docs/cli-reference/) lists command line options. These settings are useful when reviewing reports and cached data.

| Setting | Default | Meaning |
| --- | --- | --- |
| `typosquat_threshold` | 80 | Risk score threshold. Close spelling matches may also appear below it. |
| `news_results_limit` | 10 | Maximum number of news articles returned by default |
| `acquisition_news_lookback_days` | 730 | Default lookback period for acquisition news in days |
| `intelx_cache_ttl` | 21600 | Local cache lifetime in seconds (six hours) |

## Directories

The CLI defaults to `report.md` in the current working directory. The dashboard saves its [reports](/docs/reports/#output-location) under `reports/` and the IntelX cache uses `cache/`, both relative to the directory containing the `farsight` package. In a source checkout this is the repository root.

Keep the contents of both directories private. Review files for personal identifiers, domain names and sensitive results before sharing them.
