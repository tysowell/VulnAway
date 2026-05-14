# Security Policy

VulnAway is a tool for fetching and processing vulnerability data, so
its own threat surface matters. This document explains how to report
issues you find and what existing hardening you can build on.

## Supported versions

VulnAway is a single-file Python module. Security fixes are applied to
the latest revision of `main`; there are no maintained release
branches.

| Version | Supported |
| --- | --- |
| `main` (latest commit) | Yes |
| Older revisions | No -- please update before reporting |

## Reporting a vulnerability

Please report security issues **privately** rather than opening a
public issue or pull request.

* **Preferred:** Use GitHub's "Report a vulnerability" button on the
  **Security** tab of this repository. That opens a private security
  advisory only the maintainer can see.
* **Fallback:** email `ty.sowell@gmail.com` with the subject
  `[VulnAway security]`.

Please include, at minimum:

* A description of the issue and the suspected impact (e.g., RCE,
  data exfiltration, denial-of-service, supply-chain risk to
  downstream consumers of the CSV or ZIPs).
* Steps to reproduce, or a proof-of-concept payload if you have one.
* The Python version and operating system you observed it on.
* Whether a `GITHUB_TOKEN` was set, and if so what scopes it had
  (do **not** include the token itself).

### What to expect

* Acknowledgement of receipt within **5 business days**.
* A triage decision (accepted / needs more info / not a vulnerability)
  within **10 business days**.
* A target fix window of **30 days** for high-impact issues; lower
  severity items get scheduled into normal work.
* Once a fix lands, I will credit the reporter in the commit message
  and (if applicable) the GitHub Security Advisory unless you ask me
  not to.

## Existing hardening

Before reporting, please skim the **Security model** section of the
README. The current code already defends against:

* `urllib` opening `file://` URLs (every request runs through
  `_assert_safe_url`).
* SSRF / token leakage via a tampered `Link: rel="next"` header
  (follow-up URLs are pinned to `api.github.com`; CISA fetches are
  pinned to `www.cisa.gov`).
* Indefinite stalls from a hostile `Retry-After` /
  `X-RateLimit-Reset` (capped at `MAX_RETRY_DELAY_SECONDS = 300`).
* Zip Slip in downstream extractors via a poisoned `ghsa_id`
  (`_safe_entry_name` strips path separators; duplicate names are
  suffixed).
* CSV / spreadsheet formula injection in advisory text (`_csv_safe`
  prefixes any cell beginning with `=`, `+`, `-`, `@`, tab, or CR
  with a single quote, per OWASP CSV Injection guidance).
* Token logging (`GITHUB_TOKEN` is read once, attached only when the
  URL is on `api.github.com`, and never printed).

Reports that extend, refine, or contradict the above are especially
welcome.

## Out of scope

The following are known limitations rather than vulnerabilities and
will be closed without a fix:

* Anything that requires the attacker to already have local code
  execution as the user running VulnAway.
* Rate-limit exhaustion against `api.github.com` or
  `www.cisa.gov` when no `GITHUB_TOKEN` is set -- this is a property
  of those services, not VulnAway.
* The contents of advisory data itself being wrong or out of date --
  that's an upstream issue with the GitHub Advisory Database or the
  CISA KEV feed.
