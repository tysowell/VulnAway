# VulnAway

[![tests](https://github.com/tysowell/VulnAway/actions/workflows/tests.yml/badge.svg)](https://github.com/tysowell/VulnAway/actions/workflows/tests.yml)
[![python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](#requirements)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

> Lightweight downloader for the GitHub Advisory Database that groups the
> advisories by severity into ZIP archives and emits a CSV summary
> flagged against the CISA Known Exploited Vulnerabilities (KEV) catalog.

Single-file Python module + CLI. **Standard library only — no `pip install`
required to run it.**

## What it does

Implements the Crogl FDE/Support coding exercise:

1. **Minimum requirement.** Download every GitHub-reviewed security
   advisory for an ecosystem and produce four ZIPs — `low.zip`,
   `moderate.zip`, `high.zip`, `critical.zip` — each containing one
   `<GHSA-ID>.json` file per advisory in that bucket.
2. **Extra credit.** Emit a CSV with one row per advisory and the most
   useful summary fields.
3. **Extra credit.** That CSV has a **`KEV`** column. The value is `1`
   when the advisory's CVE is in the
   [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
   and blank otherwise.

## Quick start

```bash
# Optional but strongly recommended (raises GitHub's anonymous 60 req/hr
# limit to 5000 req/hr authenticated):
export GITHUB_TOKEN=ghp_...

# Non-interactive: fetch -> ZIPs -> CSV in one shot.
python vulnaway.py --all

# Or use the menu:
python vulnaway.py
```

Prefer installing it like a regular tool? `pyproject.toml` exposes a
`vulnaway` console script, so:

```bash
pip install .
vulnaway --all
vulnaway              # menu
```

Both flows do the same thing; the script form is just convenient when
you don't want to remember the path to `vulnaway.py`. There are still
no runtime dependencies — `pip install` only writes the entry point.

Outputs land in `./out/` by default:

```
out/
  advisories_pip.json     # cached raw payload (re-run ZIP/CSV without re-fetching)
  advisories_pip.csv      # CSV summary with the KEV column
  zips/
    pip/                  # per-ecosystem so switching ecosystems never clobbers
      low.zip
      moderate.zip
      high.zip
      critical.zip
```

### CLI flags

| Flag | Default | What it does |
| --- | --- | --- |
| `--ecosystem` | `pip` | Advisory ecosystem (`pip`, `npm`, `maven`, `go`, ...). |
| `--out` | `out` | Output directory. |
| `--all` | off | Non-interactive: run fetch + ZIPs + CSV and exit. |
| `--list-ecosystems` | off | Print every ecosystem VulnAway knows about, then exit. |

Don't remember the exact ecosystem string? Either run `python vulnaway.py
--list-ecosystems` for a quick reference, or pick one from the numbered
list inside the menu's **Configure** step (option 5) — typing the
number is enough.

### Menu

```
VulnAway  [ecosystem=pip  out=out]
  1) Fetch advisories (download + cache)
  2) Build severity ZIPs (low/moderate/high/critical)
  3) Build CSV summary with CISA KEV flag
  4) Run all (fetch -> ZIPs -> CSV)
  5) Inventory: which ecosystems are done?
  6) Configure (ecosystem / output dir)
  7) Quit
```

Step 1 caches the raw advisories to disk so steps 2 and 3 can be re-run
without paying the network cost again. **The cache survives across
sessions** — quit, come back later, and the menu header will show the
absolute path of the cache plus the advisory count, so you can pick up
where you left off:

```
VulnAway  [ecosystem=pip  out=out]
  cache: /home/you/proj/out/advisories_pip.json (5234 advisories, 8.2 MB, fetched 2026-05-13 17:14)
  1) Fetch advisories (download + cache)
  ...
```

If the cache isn't found across sessions, the most common cause is
launching `vulnaway.py` from a different working directory than last
time (the default `--out out` is relative). Pass an absolute path
(`--out C:\path\to\vulnaway_out`) to pin it.

#### Don't repeat yourself

Two safety nets keep you from accidentally redoing work after a long
break (or after switching machines):

* **Option 5 — Inventory.** Tabulates every ecosystem with on-disk
  artifacts under `--out`, showing whether the fetch, the CSV, and the
  ZIPs are present (and when they were last built). Use it before you
  start to see what's already done:

  ```
  Inventory of /home/you/proj/out:
    ecosystem  fetch                    csv                       zips
    ---------  -----------------------  ------------------------  -----------------------
    npm        8123 (2026-05-12 09:11)  yes (2026-05-12 09:14)    -
    pip        5234 (2026-05-13 17:14)  yes (2026-05-13 17:16)    4/4 (2026-05-13 17:15)
  ```

* **Redo confirmations.** Options 1, 2, 3, and 4 detect when an artifact
  for the current ecosystem already exists and ask before overwriting:

  ```
  Choose: 1
  You already have a fetched cache for 'pip' (5234 advisories,
  last fetched 2026-05-13 17:14). Re-fetch and overwrite? [y/N]:
    skipped (existing cache preserved)
  ```

  The default is **no** so mashing Enter never clobbers prior work. The
  non-interactive `--all` CLI flag intentionally **skips** these prompts
  so scripted/CI use is unchanged.

## CSV schema

| Column | Source |
| --- | --- |
| `ghsa_id` | `ghsa_id` |
| `cve_id` | `cve_id` |
| `severity` | normalized to `low` / `moderate` / `high` / `critical` |
| `cvss_score` | `cvss.score` |
| `published_at` | `published_at` |
| `updated_at` | `updated_at` |
| `withdrawn_at` | `withdrawn_at` |
| `summary` | `summary` (newlines flattened to spaces) |
| `vulnerable_packages` | `"ecosystem:name@range"` joined with `; ` |
| `cwes` | CWE IDs joined with `; ` |
| `url` | `html_url` |
| `KEV` | `1` if `cve_id` is in the CISA KEV feed, else empty |

## Architecture

```mermaid
flowchart LR
    GH["GitHub Advisories API<br/>api.github.com/advisories"] -->|"paginated JSON<br/>(Link: rel=next)"| F["fetch_advisories()"]
    F --> C[("out/advisories_*.json<br/>cache")]
    C --> B["bucket_by_severity()"]
    B --> Z["write_zips()"]
    Z --> ZIPS["out/zips/&lt;ecosystem&gt;/{low,moderate,high,critical}.zip"]
    CISA["CISA KEV JSON feed"] --> K["fetch_kev_cves()"]
    K --> CSV["write_csv()"]
    C --> CSV
    CSV --> OUT["out/advisories_*.csv"]
```

Every box on the right of the diagram is a small pure function exported
from `vulnaway`. The menu/CLI is the only stateful piece.

### Why these design choices

| Choice | Reason |
| --- | --- |
| **stdlib only** (`urllib`, `json`, `csv`, `zipfile`) | The user wanted zero bloat. No transitive supply-chain risk for a *security* tool. |
| **Single file** with `__all__` | Drop straight into another project: `from vulnaway import fetch_advisories, write_csv`. |
| **Cache the raw payload** | The fetch is the expensive step; re-running ZIP/CSV must not re-hit GitHub. |
| **Pagination via `Link: rel="next"`** | GitHub's documented mechanism; survives changes to underlying cursor format. |
| **Retry + backoff with `Retry-After` / `X-RateLimit-Reset`** | Real rate-limit handling, not a sleep loop. |
| **`medium` → `moderate`** | The spec wants `moderate.zip`. The API field is `medium`. Normalised once in one place. |
| **Empty ZIPs still written** | Predictable output; downstream tools don't need to special-case missing files. |
| **`_skipped` bucket for unknown severities** | Data is never silently dropped — the count is surfaced in the menu output. |

## Security model

VulnAway is a tool that fetches and processes vulnerability data, so its
own threat surface matters. The following hardening is in place and
exercised by the test suite:

| Risk | Mitigation |
| --- | --- |
| `urllib.request` opens `file://` URLs by default | `_assert_safe_url()` rejects any non-`https://` scheme before every request. |
| SSRF / token leak via a tampered `Link: rel="next"` header | The same guard pins follow-up URLs to `api.github.com`; the CISA fetch is pinned to `www.cisa.gov`. |
| SSRF via an HTTP 30x redirect from the expected origin to an attacker-controlled host (or to `file://`) | `_SafeRedirectHandler` re-runs `_assert_safe_url()` on every redirect target, so the allow-list pin holds across all hops, not just the initial URL. |
| Memory-exhaustion DoS from a hostile or buggy upstream returning a multi-GB body | `_read_bounded()` caps any single HTTP response at `MAX_RESPONSE_BYTES = 32 MiB`; cache files at `MAX_CACHE_BYTES = 256 MiB`. Both refuse to load before parsing. |
| Runaway pagination: a looping `Link: rel="next"` chain (buggy upstream, MITM) | `fetch_advisories` enforces `MAX_PAGES = 1000` and raises rather than spinning forever. |
| Local path traversal: `cfg.ecosystem` interpolated into `cache_file` / `csv_file` / `zip_dir` could escape `out_dir` (e.g. a wrapper that accepts user input as ecosystem) | `Config.__post_init__` validates against `^[a-z0-9_-]{1,32}$`; the interactive `_prompt_ecosystem` and the inventory's on-disk discovery both apply the same regex. |
| Hostile `Retry-After` / `X-RateLimit-Reset` causing an effectively infinite sleep | Capped at `MAX_RETRY_DELAY_SECONDS = 300`. |
| Zip Slip in downstream extractors via a poisoned `ghsa_id` like `../../etc/passwd` | `_safe_entry_name()` strips path separators and collapses to an allowlist; duplicate names are suffixed. |
| CSV / spreadsheet formula injection — advisory text starting with `=`, `+`, `-`, `@`, tab, or CR can execute formulas in Excel/Sheets | `_csv_safe()` prefixes any such cell with a single quote (OWASP CSV Injection guidance). |
| Token logging | The `GITHUB_TOKEN` is read once from the environment, attached only when the URL is on `api.github.com`, and never printed. |
| Compromised GitHub Action maintainer re-pointing a mutable `@v6` tag | Workflow steps are pinned to commit SHAs (with version comments); Dependabot keeps them current. `actions/checkout` runs with `persist-credentials: false` so the read-only `GITHUB_TOKEN` is not persisted on the runner. |

TLS verification is on by default (CPython verifies certificates via the
system trust store), and `json.loads` does not execute code, so untrusted
payloads cannot achieve RCE on parse.

If you find something not covered by the table above, please follow the
private-disclosure process in [`SECURITY.md`](SECURITY.md) rather than
opening a public issue.

## Embedding in a larger project

```python
from pathlib import Path
from vulnaway import (
    Config, fetch_advisories, fetch_kev_cves,
    bucket_by_severity, write_zips, write_csv,
)

cfg = Config(ecosystem="npm", out_dir=Path("/data/vulnaway"))
advisories = list(fetch_advisories(cfg))
kev = fetch_kev_cves(cfg)
write_zips(bucket_by_severity(advisories), cfg.zip_dir)
write_csv(advisories, kev, cfg.csv_file)
```

## Tests

```bash
python -m unittest discover -s tests -v
```

Nine tests, no network access — fixtures cover the parser, the bucket
normalisation, the four-ZIP layout, and the KEV column.

## Requirements

* Python 3.10 or newer (uses PEP 604 `X | None` typing).
* No third-party packages.

A `GITHUB_TOKEN` environment variable is optional but recommended:
without it GitHub limits anonymous traffic to 60 requests/hour, which is
not enough to page through the entire `pip` corpus (currently >5,000
advisories at 100/page).

## License

MIT — see `LICENSE`.
