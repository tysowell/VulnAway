"""VulnAway - lightweight GitHub Advisory Database fetcher.

Downloads GitHub-reviewed security advisories, groups them by severity into
four ZIP archives (low / moderate / high / critical), and emits a CSV summary
annotated with a ``KEV`` column flagging entries present in the CISA Known
Exploited Vulnerabilities catalog.

Design goals
------------
* Standard library only - no third-party runtime dependencies.
* Each pipeline stage is an importable pure function so the module can be
  embedded in a larger project; the CLI is just a thin driver.
* Resumable: the raw advisory payload is cached on disk so re-runs of the
  ZIP and CSV stages do not re-hit the network.

References
----------
* GitHub Advisory Database REST API
  https://docs.github.com/en/rest/security-advisories/global-advisories
* CISA Known Exploited Vulnerabilities Catalog (JSON feed)
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

__all__ = [
    "Config",
    "KNOWN_ECOSYSTEMS",
    "ECOSYSTEM_NAMES",
    "EcosystemStatus",
    "fetch_advisories",
    "fetch_kev_cves",
    "bucket_by_severity",
    "write_zips",
    "write_csv",
    "load_cached_advisories",
    "save_cached_advisories",
    "inventory_for_ecosystem",
    "inventory_all",
]

GITHUB_API = "https://api.github.com/advisories"
GITHUB_API_HOST = "api.github.com"
CISA_KEV_FEED = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
CISA_KEV_HOST = "www.cisa.gov"
USER_AGENT = "VulnAway/1.0 (+https://github.com/)"

# Hard cap on any server-supplied retry delay so a hostile or malformed
# Retry-After / X-RateLimit-Reset cannot stall the script indefinitely.
MAX_RETRY_DELAY_SECONDS = 300.0

# Hard cap on any single HTTP response body we will load into memory.
# GitHub's `per_page=100` pages cap out near ~1 MB; CISA KEV is ~2 MB.
# 32 MiB gives ~16x headroom over today's traffic but stops a hostile
# multi-GB body from OOMing the process before we ever parse it.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024

# Hard cap on the size of the on-disk advisory cache before we will load
# it. The whole pip corpus today is ~25 MB; 256 MiB is ~10x headroom and
# stops a poisoned cache file from being silently swallowed.
MAX_CACHE_BYTES = 256 * 1024 * 1024

# Hard cap on how many ``Link: rel="next"`` follow-ups fetch_advisories
# will chase before giving up. At 100 advisories/page this is 100 000
# advisories, far above any ecosystem in 2026, but bounds a runaway loop
# from a misbehaving upstream.
MAX_PAGES = 1000

# Validates anything we are about to interpolate into a file path. The
# GitHub ecosystem slugs all match this pattern already; we still apply
# it defensively so that a future code path passing user input as the
# ecosystem (e.g. a web wrapper) cannot use ``../etc/passwd`` to escape
# ``out_dir`` via Config.cache_file / csv_file / zip_dir.
_ECOSYSTEM_RE = re.compile(r"^[a-z0-9_-]{1,32}$")

# GHSA IDs are "GHSA-xxxx-xxxx-xxxx". Anything else gets sanitised before
# being used as a file name to prevent Zip Slip in downstream extractors.
_SAFE_FILENAME_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

# Spec buckets. The GitHub API returns severity "medium"; the database UI
# (and our spec) call that bucket "moderate", so we normalise on write.
SEVERITY_BUCKETS = ("low", "moderate", "high", "critical")
_API_TO_BUCKET = {
    "low": "low",
    "medium": "moderate",
    "moderate": "moderate",
    "high": "high",
    "critical": "critical",
}

# GitHub Advisory Database ecosystems accepted by the `ecosystem` query
# parameter. Sourced from:
# https://docs.github.com/en/rest/security-advisories/global-advisories
# Kept as an ordered tuple so the CLI can show a stable numbered menu.
KNOWN_ECOSYSTEMS: tuple[tuple[str, str], ...] = (
    ("actions", "GitHub Actions"),
    ("composer", "PHP (Packagist)"),
    ("erlang", "Erlang / Elixir (Hex)"),
    ("go", "Go modules"),
    ("maven", "Java (Maven Central)"),
    ("npm", "JavaScript / Node (npm)"),
    ("nuget", ".NET (NuGet)"),
    ("other", "Uncategorised / no registry"),
    ("pip", "Python (PyPI)"),
    ("pub", "Dart / Flutter (pub.dev)"),
    ("rubygems", "Ruby (RubyGems)"),
    ("rust", "Rust (crates.io)"),
    ("swift", "Swift Package Manager"),
)
ECOSYSTEM_NAMES: tuple[str, ...] = tuple(name for name, _ in KNOWN_ECOSYSTEMS)


@dataclass
class Config:
    """Runtime configuration. Kept as a dataclass so callers can construct
    one directly when embedding the library."""

    ecosystem: str = "pip"
    advisory_type: str = "reviewed"
    out_dir: Path = field(default_factory=lambda: Path("out"))
    per_page: int = 100
    token: str | None = field(default_factory=lambda: os.environ.get("GITHUB_TOKEN"))
    request_timeout: float = 30.0
    max_retries: int = 5

    def __post_init__(self) -> None:
        # Reject any ecosystem string that could escape ``out_dir`` when
        # it is later interpolated into cache_file / csv_file / zip_dir,
        # or that could ride along into an Accept/URL header.
        if not isinstance(self.ecosystem, str) or not _ECOSYSTEM_RE.fullmatch(
            self.ecosystem
        ):
            raise ValueError(
                f"invalid ecosystem {self.ecosystem!r}: "
                "must match ^[a-z0-9_-]{1,32}$"
            )

    @property
    def cache_file(self) -> Path:
        return self.out_dir / f"advisories_{self.ecosystem}.json"

    @property
    def csv_file(self) -> Path:
        return self.out_dir / f"advisories_{self.ecosystem}.csv"

    @property
    def zip_dir(self) -> Path:
        # Per-ecosystem subfolder so building ZIPs for "pip" then "npm" does
        # not silently overwrite the earlier ecosystem's archives. This is
        # also what makes the Inventory view (menu option 5) able to report
        # "which ecosystems have ZIPs" meaningfully.
        return self.out_dir / "zips" / self.ecosystem


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #

def _assert_safe_url(url: str, allowed_hosts: tuple[str, ...]) -> None:
    """Reject anything that is not https:// on an explicitly allowed host.

    Defends against:
      * ``file://`` URLs (urllib.request opens them by default),
      * plaintext ``http://`` downgrades,
      * SSRF / token leakage if a ``Link: rel="next"`` header or an
        HTTP redirect points to a non-GitHub host.
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"refusing non-https URL: {url!r}")
    if parsed.hostname not in allowed_hosts:
        raise ValueError(
            f"refusing URL on unexpected host {parsed.hostname!r}: {url!r}"
        )


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that re-runs ``_assert_safe_url`` on the target.

    Without this, ``urlopen`` would silently follow a 301/302 from
    api.github.com to evil.example -- or even ``file:///etc/passwd`` --
    bypassing our initial allow-list check. Pinning every redirect hop
    closes the SSRF/exfil path even if upstream is compromised.
    """

    def __init__(self, allowed_hosts: tuple[str, ...]) -> None:
        self._allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _assert_safe_url(newurl, self._allowed_hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_bounded(resp: Any, limit: int) -> bytes:
    """Read the response body, refusing to load more than ``limit`` bytes.

    Defends against a hostile or buggy upstream that returns a multi-GB
    body, which would otherwise OOM the process inside ``resp.read()``.
    """
    chunks: list[bytes] = []
    total = 0
    while True:
        # Always request one byte past the remaining cap so a body that
        # is exactly ``limit`` bytes is accepted but ``limit + 1`` is not.
        remaining = limit - total + 1
        if remaining <= 0:
            raise RuntimeError(
                f"response body exceeded {limit} bytes; refusing to load"
            )
        chunk = resp.read(min(65536, remaining))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise RuntimeError(
                f"response body exceeded {limit} bytes; refusing to load"
            )


def _safe_read_text(path: Path, limit: int) -> str:
    """Read a UTF-8 text file but refuse if it exceeds ``limit`` bytes.

    The on-disk cache is trusted-because-we-wrote-it, but a poisoned or
    accidentally-replaced cache file should fail closed rather than be
    fed straight into ``json.loads``.
    """
    size = path.stat().st_size
    if size > limit:
        raise RuntimeError(
            f"{path} is {size} bytes, exceeds {limit} byte cap; "
            "refusing to load. Re-run option 1 to rebuild the cache."
        )
    return path.read_text(encoding="utf-8")


def _request(
    url: str,
    cfg: Config,
    *,
    allowed_hosts: tuple[str, ...],
    accept: str = "application/json",
) -> tuple[bytes, dict[str, str]]:
    """Perform a GET with retry/backoff. Returns (body, headers).

    ``allowed_hosts`` is enforced before *every* hop -- the initial URL,
    each ``Link: rel="next"`` continuation, and each HTTP redirect target
    -- so a tampered header, redirect, or compromised upstream cannot
    pull us off the expected origin.
    """
    _assert_safe_url(url, allowed_hosts)

    headers = {"User-Agent": USER_AGENT, "Accept": accept}
    parsed = urllib.parse.urlsplit(url)
    if cfg.token and parsed.hostname == GITHUB_API_HOST:
        headers["Authorization"] = f"Bearer {cfg.token}"
        headers["X-GitHub-Api-Version"] = "2022-11-28"

    req = urllib.request.Request(url, headers=headers)
    # Per-call opener so the allow-list captured in the redirect handler
    # always matches the allow-list checked for this URL.
    opener = urllib.request.build_opener(_SafeRedirectHandler(allowed_hosts))
    delay = 1.0
    for attempt in range(1, cfg.max_retries + 1):
        try:
            with opener.open(req, timeout=cfg.request_timeout) as resp:
                body = _read_bounded(resp, MAX_RESPONSE_BYTES)
                return body, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            # Respect rate limiting: GitHub returns 403/429 with Retry-After
            # or X-RateLimit-Reset (epoch seconds).
            if e.code in (403, 429, 500, 502, 503, 504) and attempt < cfg.max_retries:
                # Cap server-supplied wait so a hostile Retry-After can't hang us.
                wait = min(_retry_after_seconds(e.headers) or delay, MAX_RETRY_DELAY_SECONDS)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            raise
        except urllib.error.URLError:
            if attempt < cfg.max_retries:
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            raise
    raise RuntimeError(f"Exhausted retries for {url}")


def _retry_after_seconds(headers: Any) -> float | None:
    if headers is None:
        return None
    ra = headers.get("Retry-After")
    if ra:
        try:
            return float(ra)
        except ValueError:
            return None
    reset = headers.get("X-RateLimit-Reset")
    if reset:
        try:
            return max(0.0, float(reset) - time.time())
        except ValueError:
            return None
    return None


def _parse_next_link(link_header: str | None) -> str | None:
    """Parse an RFC 5988 ``Link`` header and return the ``rel="next"`` URL."""
    if not link_header:
        return None
    for part in link_header.split(","):
        segments = part.split(";")
        if len(segments) < 2:
            continue
        url = segments[0].strip().lstrip("<").rstrip(">")
        for param in segments[1:]:
            if param.strip().lower() == 'rel="next"':
                return url
    return None


# --------------------------------------------------------------------------- #
# Advisory fetcher
# --------------------------------------------------------------------------- #

def fetch_advisories(cfg: Config, *, progress: bool = False) -> Iterator[dict[str, Any]]:
    """Yield every advisory matching ``cfg.ecosystem`` and ``cfg.advisory_type``.

    Pagination follows the ``Link: rel="next"`` header; this is GitHub's
    documented cursor mechanism and keeps us forward-compatible with their
    paging scheme.
    """
    params = {
        "type": cfg.advisory_type,
        "ecosystem": cfg.ecosystem,
        "per_page": str(cfg.per_page),
    }
    url: str | None = f"{GITHUB_API}?{urllib.parse.urlencode(params)}"
    fetched = 0
    pages = 0
    while url:
        # Defense in depth: bound the Link-chasing loop so a misbehaving
        # upstream cannot keep us paginating forever.
        if pages >= MAX_PAGES:
            raise RuntimeError(
                f"refusing to fetch beyond {MAX_PAGES} pages from "
                f"{GITHUB_API}; possible looping Link header"
            )
        pages += 1
        body, headers = _request(
            url,
            cfg,
            allowed_hosts=(GITHUB_API_HOST,),
            accept="application/vnd.github+json",
        )
        page = json.loads(body.decode("utf-8"))
        if not isinstance(page, list):
            raise RuntimeError(f"Unexpected response from {url}: {page!r}")
        for adv in page:
            yield adv
        fetched += len(page)
        if progress:
            print(f"  fetched {fetched} advisories...", file=sys.stderr)
        url = _parse_next_link(headers.get("link"))


def save_cached_advisories(advisories: Iterable[dict[str, Any]], cfg: Config) -> Path:
    cfg.out_dir.mkdir(parents=True, exist_ok=True)
    data = list(advisories)
    cfg.cache_file.write_text(json.dumps(data), encoding="utf-8")
    return cfg.cache_file


def load_cached_advisories(cfg: Config) -> list[dict[str, Any]]:
    if not cfg.cache_file.exists():
        raise FileNotFoundError(
            f"No cached advisories at {cfg.cache_file.resolve()}. "
            "Run option 1 (Fetch) first -- the cache survives across "
            "sessions, so once it exists you can re-run options 2 and 3 "
            "anytime without re-downloading."
        )
    return json.loads(_safe_read_text(cfg.cache_file, MAX_CACHE_BYTES))


# --------------------------------------------------------------------------- #
# CISA KEV
# --------------------------------------------------------------------------- #

def fetch_kev_cves(cfg: Config) -> set[str]:
    """Return the set of CVE IDs in the CISA Known Exploited Vulnerabilities feed."""
    body, _ = _request(CISA_KEV_FEED, cfg, allowed_hosts=(CISA_KEV_HOST,))
    doc = json.loads(body.decode("utf-8"))
    return {v["cveID"] for v in doc.get("vulnerabilities", []) if v.get("cveID")}


# --------------------------------------------------------------------------- #
# Bucketing / persistence
# --------------------------------------------------------------------------- #

def _bucket_of(advisory: dict[str, Any]) -> str | None:
    sev = (advisory.get("severity") or "").lower()
    return _API_TO_BUCKET.get(sev)


def bucket_by_severity(
    advisories: Iterable[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Group advisories into the four spec buckets. Unknown severities are
    returned under the ``"_skipped"`` key so the caller can report them
    instead of silently losing data."""
    buckets: dict[str, list[dict[str, Any]]] = {b: [] for b in SEVERITY_BUCKETS}
    buckets["_skipped"] = []
    for adv in advisories:
        bucket = _bucket_of(adv)
        if bucket is None:
            buckets["_skipped"].append(adv)
        else:
            buckets[bucket].append(adv)
    return buckets


def _safe_entry_name(raw: str | None, fallback: str) -> str:
    """Return a Zip-Slip-safe filename.

    Strips path separators and any character outside a conservative
    allowlist so that an attacker-controlled ``ghsa_id`` like
    ``../../etc/passwd`` cannot escape the archive when a user later
    extracts it.
    """
    candidate = (raw or "").strip()
    cleaned = "".join(c if c in _SAFE_FILENAME_CHARS else "_" for c in candidate)
    cleaned = cleaned.strip("._")  # no leading dots / underscores
    return cleaned[:80] or fallback


def write_zips(
    buckets: dict[str, list[dict[str, Any]]], zip_dir: Path
) -> dict[str, Path]:
    """Write one ZIP per spec bucket. Each advisory is stored as ``<ghsa>.json``.

    Empty buckets still produce an (empty) zip so the output is predictable.
    Entry names are sanitised to defeat Zip Slip in downstream extractors.
    """
    zip_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for bucket in SEVERITY_BUCKETS:
        path = zip_dir / f"{bucket}.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            used: set[str] = set()
            for index, adv in enumerate(buckets.get(bucket, [])):
                name = _safe_entry_name(
                    adv.get("ghsa_id") or adv.get("cve_id"),
                    fallback=f"advisory-{index}",
                )
                # Defensive: avoid name collisions inside the archive.
                final = name
                suffix = 1
                while final in used:
                    final = f"{name}-{suffix}"
                    suffix += 1
                used.add(final)
                payload = json.dumps(adv, indent=2, sort_keys=True)
                zf.writestr(f"{final}.json", payload)
        written[bucket] = path
    return written


# --------------------------------------------------------------------------- #
# CSV summary
# --------------------------------------------------------------------------- #

CSV_COLUMNS = (
    "ghsa_id",
    "cve_id",
    "severity",
    "cvss_score",
    "published_at",
    "updated_at",
    "withdrawn_at",
    "summary",
    "vulnerable_packages",
    "cwes",
    "url",
    "KEV",
)


# Characters that, when they appear at the start of a CSV cell, are
# interpreted as the beginning of a formula by Excel / LibreOffice /
# Google Sheets. Prefixing such cells with a single quote neutralises
# the formula without distorting plain-text consumption (csv.reader,
# pandas, jq, etc. all see the leading quote as data).
_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: Any) -> str:
    """Defuse CSV / spreadsheet formula injection (OWASP "CSV Injection")."""
    text = "" if value is None else str(value)
    if text and text[0] in _CSV_FORMULA_TRIGGERS:
        return "'" + text
    return text


def _package_summary(advisory: dict[str, Any]) -> str:
    """Compact ``ecosystem:name@range`` list for one advisory."""
    parts: list[str] = []
    for v in advisory.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        eco = pkg.get("ecosystem", "?")
        name = pkg.get("name", "?")
        vrange = v.get("vulnerable_version_range") or "*"
        parts.append(f"{eco}:{name}@{vrange}")
    return "; ".join(parts)


def _cwes(advisory: dict[str, Any]) -> str:
    return "; ".join(c.get("cwe_id", "") for c in advisory.get("cwes") or [])


def _csv_row(advisory: dict[str, Any], kev_cves: set[str]) -> dict[str, Any]:
    cve = advisory.get("cve_id") or ""
    bucket = _bucket_of(advisory) or (advisory.get("severity") or "").lower()
    cvss = (advisory.get("cvss") or {}).get("score", "")
    raw = {
        "ghsa_id": advisory.get("ghsa_id", ""),
        "cve_id": cve,
        "severity": bucket,
        "cvss_score": cvss if cvss is not None else "",
        "published_at": advisory.get("published_at", ""),
        "updated_at": advisory.get("updated_at", ""),
        "withdrawn_at": advisory.get("withdrawn_at") or "",
        "summary": (advisory.get("summary") or "").replace("\n", " ").strip(),
        "vulnerable_packages": _package_summary(advisory),
        "cwes": _cwes(advisory),
        "url": advisory.get("html_url", ""),
        # Spec: "1" when in KEV, otherwise blank.
        "KEV": "1" if cve and cve in kev_cves else "",
    }
    # Every cell is run through the formula-injection guard.
    return {k: _csv_safe(v) for k, v in raw.items()}


def write_csv(
    advisories: Iterable[dict[str, Any]], kev_cves: set[str], path: Path
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    # newline="" per csv docs to avoid blank-line interleaving on Windows.
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for adv in advisories:
            writer.writerow(_csv_row(adv, kev_cves))
    return path


# --------------------------------------------------------------------------- #
# Inventory: which ecosystems already have artifacts on disk
# --------------------------------------------------------------------------- #

@dataclass
class EcosystemStatus:
    """Snapshot of which pipeline outputs exist for one ecosystem.

    All counts/timestamps are best-effort: a present but unparseable cache
    file still reports ``cache_exists=True`` with ``cache_count=None`` so
    the caller can surface "exists but broken -- re-run fetch".
    """

    ecosystem: str
    cache_path: Path
    cache_exists: bool
    cache_count: int | None
    cache_mtime: float | None
    csv_path: Path
    csv_exists: bool
    csv_mtime: float | None
    zip_dir: Path
    zip_buckets_present: tuple[str, ...]
    zip_mtime: float | None

    @property
    def has_any(self) -> bool:
        return self.cache_exists or self.csv_exists or bool(self.zip_buckets_present)

    @property
    def has_all(self) -> bool:
        # "all four buckets present" is the right check; an empty bucket is
        # still a valid zip per write_zips() so its file should exist.
        return (
            self.cache_exists
            and self.csv_exists
            and len(self.zip_buckets_present) == len(SEVERITY_BUCKETS)
        )


def inventory_for_ecosystem(ecosystem: str, out_dir: Path) -> EcosystemStatus:
    """Report which artifacts already exist for ``ecosystem`` under ``out_dir``."""
    cfg = Config(ecosystem=ecosystem, out_dir=out_dir)

    cache_exists = cfg.cache_file.exists()
    cache_count: int | None = None
    cache_mtime: float | None = None
    if cache_exists:
        try:
            cache_mtime = cfg.cache_file.stat().st_mtime
            # Parsing the cache here is the same cost as _cache_status();
            # it's fine for a menu redraw on multi-MB files. ``RuntimeError``
            # covers the size-cap refusal from ``_safe_read_text``.
            cache_count = len(
                json.loads(_safe_read_text(cfg.cache_file, MAX_CACHE_BYTES))
            )
        except (OSError, ValueError, RuntimeError):
            cache_count = None

    csv_exists = cfg.csv_file.exists()
    csv_mtime = cfg.csv_file.stat().st_mtime if csv_exists else None

    present: list[str] = []
    zip_mtime: float | None = None
    for bucket in SEVERITY_BUCKETS:
        zp = cfg.zip_dir / f"{bucket}.zip"
        if zp.exists():
            present.append(bucket)
            mt = zp.stat().st_mtime
            if zip_mtime is None or mt > zip_mtime:
                zip_mtime = mt

    return EcosystemStatus(
        ecosystem=ecosystem,
        cache_path=cfg.cache_file,
        cache_exists=cache_exists,
        cache_count=cache_count,
        cache_mtime=cache_mtime,
        csv_path=cfg.csv_file,
        csv_exists=csv_exists,
        csv_mtime=csv_mtime,
        zip_dir=cfg.zip_dir,
        zip_buckets_present=tuple(present),
        zip_mtime=zip_mtime,
    )


def inventory_all(out_dir: Path) -> list[EcosystemStatus]:
    """Inventory every ecosystem with on-disk artifacts under ``out_dir``.

    Iterates the curated ``KNOWN_ECOSYSTEMS`` list first (stable order),
    then any extra ecosystem names discovered on disk -- so a future
    GitHub ecosystem that the code doesn't know about still shows up.
    Only ecosystems with at least one artifact are returned; the menu's
    "no completed work found" path is the caller's responsibility.
    """
    known = list(ECOSYSTEM_NAMES)
    discovered: set[str] = set()
    if out_dir.exists():
        # advisories_<eco>.json -> fetch artifact for <eco>
        for f in out_dir.glob("advisories_*.json"):
            stem = f.stem  # e.g. "advisories_pip"
            prefix = "advisories_"
            if stem.startswith(prefix):
                discovered.add(stem[len(prefix):])
        # zips/<eco>/*.zip -> zip artifact for <eco>
        zips_root = out_dir / "zips"
        if zips_root.is_dir():
            for d in zips_root.iterdir():
                if d.is_dir():
                    discovered.add(d.name)
    # Defensive: a stray file on disk with a name like ``advisories_..json``
    # would pass discovery but fail Config's validator. Filter those out
    # here so a single weird file doesn't blow up the whole inventory.
    extras = sorted(
        e for e in (discovered - set(known)) if _ECOSYSTEM_RE.fullmatch(e)
    )
    ordered = known + extras
    statuses = [inventory_for_ecosystem(eco, out_dir) for eco in ordered]
    return [s for s in statuses if s.has_any]


# --------------------------------------------------------------------------- #
# CLI / menu
# --------------------------------------------------------------------------- #

def _do_fetch(cfg: Config) -> int:
    print(f"Fetching {cfg.advisory_type} advisories for ecosystem={cfg.ecosystem}...")
    if not cfg.token:
        print("  (no GITHUB_TOKEN set - using 60 req/hr anonymous limit)")
    advisories = list(fetch_advisories(cfg, progress=True))
    save_cached_advisories(advisories, cfg)
    print(f"  saved {len(advisories)} advisories -> {cfg.cache_file}")
    return len(advisories)


def _do_zips(cfg: Config) -> dict[str, Path]:
    advisories = load_cached_advisories(cfg)
    buckets = bucket_by_severity(advisories)
    written = write_zips(buckets, cfg.zip_dir)
    for bucket in SEVERITY_BUCKETS:
        print(f"  {bucket:>8}: {len(buckets[bucket]):>5}  -> {written[bucket]}")
    if buckets["_skipped"]:
        print(f"  (skipped {len(buckets['_skipped'])} with unknown severity)")
    return written


def _do_csv(cfg: Config) -> Path:
    advisories = load_cached_advisories(cfg)
    print("Fetching CISA KEV catalog...")
    kev = fetch_kev_cves(cfg)
    print(f"  KEV catalog: {len(kev)} CVEs")
    path = write_csv(advisories, kev, cfg.csv_file)
    flagged = sum(
        1 for a in advisories if a.get("cve_id") and a["cve_id"] in kev
    )
    print(f"  wrote {len(advisories)} rows ({flagged} flagged KEV) -> {path}")
    return path


def _cache_status(cfg: Config) -> str:
    """Short human-readable summary of the on-disk advisory cache.

    Surfaced in the menu so a user re-entering the script can see at a
    glance whether the prior fetch is still loadable for steps 2 and 3.
    """
    path = cfg.cache_file
    if not path.exists():
        return f"cache: (none) -- run option 1 to populate {path}"
    try:
        stat = path.stat()
        size_mb = stat.st_size / (1024 * 1024)
        mtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(stat.st_mtime))
        # Counting requires a parse; the cache is a JSON array of objects.
        # On a multi-MB file this is ~tens of ms -- fine for a menu redraw.
        count = len(json.loads(_safe_read_text(path, MAX_CACHE_BYTES)))
        return (
            f"cache: {path.resolve()} "
            f"({count} advisories, {size_mb:.1f} MB, fetched {mtime})"
        )
    except (OSError, ValueError, RuntimeError) as exc:
        return f"cache: {path} EXISTS BUT UNREADABLE ({exc}) -- re-run option 1"


def _fmt_mtime(mtime: float | None) -> str:
    if mtime is None:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime))


def _print_inventory(cfg: Config) -> None:
    """Tabulate which ecosystems have on-disk artifacts under ``cfg.out_dir``.

    Surfaced as a menu option so a user re-entering the script can see at
    a glance which steps they've already taken and skip redoing them.
    """
    statuses = inventory_all(cfg.out_dir)
    out_resolved = cfg.out_dir.resolve()
    print(f"Inventory of {out_resolved}:")
    if not statuses:
        print("  (no completed work found -- nothing fetched, no CSVs, no ZIPs)")
        return

    # Compact, fixed-width columns so the output stays readable in 80 cols.
    header = ("ecosystem", "fetch", "csv", "zips")
    rows: list[tuple[str, str, str, str]] = []
    for s in statuses:
        if s.cache_exists:
            count = s.cache_count if s.cache_count is not None else "?"
            fetch_cell = f"{count} ({_fmt_mtime(s.cache_mtime)})"
        else:
            fetch_cell = "-"
        csv_cell = f"yes ({_fmt_mtime(s.csv_mtime)})" if s.csv_exists else "-"
        if s.zip_buckets_present:
            n = len(s.zip_buckets_present)
            total = len(SEVERITY_BUCKETS)
            zip_cell = f"{n}/{total} ({_fmt_mtime(s.zip_mtime)})"
        else:
            zip_cell = "-"
        rows.append((s.ecosystem, fetch_cell, csv_cell, zip_cell))

    widths = [
        max(len(header[i]), max(len(r[i]) for r in rows)) for i in range(len(header))
    ]
    fmt = "  " + "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*header))
    print("  " + "  ".join("-" * w for w in widths))
    for r in rows:
        print(fmt.format(*r))
    print()
    print(
        f"  Current ecosystem is '{cfg.ecosystem}'. "
        "Use option 6 to switch."
    )


def _confirm(prompt: str, *, default: bool = False) -> bool:
    """Y/N prompt. Returns ``default`` on empty input or EOF (piped stdin).

    Intentionally defaults to "no" for all our redo-confirmations so a
    user mashing Enter cannot accidentally clobber prior work.
    """
    suffix = " [Y/n]: " if default else " [y/N]: "
    try:
        raw = input(prompt + suffix).strip().lower()
    except EOFError:
        return default
    if not raw:
        return default
    return raw in ("y", "yes")


def _guarded_fetch(cfg: Config) -> None:
    """Run _do_fetch, but ask first if a cached fetch already exists."""
    status = inventory_for_ecosystem(cfg.ecosystem, cfg.out_dir)
    if status.cache_exists:
        count = status.cache_count if status.cache_count is not None else "?"
        msg = (
            f"You already have a fetched cache for '{cfg.ecosystem}' "
            f"({count} advisories, last fetched {_fmt_mtime(status.cache_mtime)}). "
            "Re-fetch and overwrite?"
        )
        if not _confirm(msg):
            print("  skipped (existing cache preserved)")
            return
    _do_fetch(cfg)


def _guarded_zips(cfg: Config) -> None:
    """Run _do_zips, but ask first if ZIPs already exist for this ecosystem."""
    status = inventory_for_ecosystem(cfg.ecosystem, cfg.out_dir)
    if status.zip_buckets_present:
        msg = (
            f"You already have ZIPs for '{cfg.ecosystem}' "
            f"({len(status.zip_buckets_present)}/{len(SEVERITY_BUCKETS)} buckets "
            f"in {status.zip_dir}, last built {_fmt_mtime(status.zip_mtime)}). "
            "Rebuild and overwrite?"
        )
        if not _confirm(msg):
            print("  skipped (existing ZIPs preserved)")
            return
    _do_zips(cfg)


def _guarded_csv(cfg: Config) -> None:
    """Run _do_csv, but ask first if a CSV already exists for this ecosystem."""
    status = inventory_for_ecosystem(cfg.ecosystem, cfg.out_dir)
    if status.csv_exists:
        msg = (
            f"You already have a CSV for '{cfg.ecosystem}' at {status.csv_path} "
            f"(last built {_fmt_mtime(status.csv_mtime)}). Rebuild and overwrite?"
        )
        if not _confirm(msg):
            print("  skipped (existing CSV preserved)")
            return
    _do_csv(cfg)


def _guarded_run_all(cfg: Config) -> None:
    """Run all three stages with a single up-front confirmation if any exist."""
    status = inventory_for_ecosystem(cfg.ecosystem, cfg.out_dir)
    existing: list[str] = []
    if status.cache_exists:
        existing.append("fetch")
    if status.zip_buckets_present:
        existing.append("zips")
    if status.csv_exists:
        existing.append("csv")
    if existing:
        msg = (
            f"Run-all will overwrite existing artifacts for '{cfg.ecosystem}' "
            f"({', '.join(existing)} already present). Continue?"
        )
        if not _confirm(msg):
            print("  cancelled")
            return
    _do_fetch(cfg)
    _do_zips(cfg)
    _do_csv(cfg)


def _menu_loop(cfg: Config) -> None:
    actions = {
        "1": ("Fetch advisories (download + cache)", lambda: _guarded_fetch(cfg)),
        "2": ("Build severity ZIPs (low/moderate/high/critical)", lambda: _guarded_zips(cfg)),
        "3": ("Build CSV summary with CISA KEV flag", lambda: _guarded_csv(cfg)),
        "4": ("Run all (fetch -> ZIPs -> CSV)", lambda: _guarded_run_all(cfg)),
        "5": ("Inventory: which ecosystems are done?", lambda: _print_inventory(cfg)),
        "6": ("Configure (ecosystem / output dir)", lambda: _configure(cfg)),
        "7": ("Quit", None),
    }
    # Choices that produce output the user will want to read before the
    # next menu redraw pushes it off the top of the terminal. Configure
    # (6) is interactive already so a Press-Enter prompt would be noise;
    # Quit (7) exits.
    pause_after = {"1", "2", "3", "4", "5"}
    while True:
        print()
        print(f"VulnAway  [ecosystem={cfg.ecosystem}  out={cfg.out_dir}]")
        print(f"  {_cache_status(cfg)}")
        for key, (label, _) in actions.items():
            print(f"  {key}) {label}")
        choice = input("Choose: ").strip()
        if choice == "7":
            return
        action = actions.get(choice)
        if not action:
            print("  invalid choice")
            continue
        try:
            action[1]()
        except KeyboardInterrupt:
            print("\n  interrupted")
        except Exception as exc:  # surfaced to the user, don't crash the menu
            print(f"  error: {exc}")
        # Keep output on screen until the user acknowledges; otherwise the
        # immediate menu redraw can scroll a long Inventory off the top.
        if choice in pause_after:
            try:
                input("\nPress Enter to return to the menu...")
            except EOFError:
                # Piped/non-interactive stdin: just fall through.
                return


def _print_ecosystems() -> None:
    """Print the numbered list of GitHub Advisory ecosystems."""
    print("  Available ecosystems:")
    width = max(len(name) for name in ECOSYSTEM_NAMES)
    for index, (name, description) in enumerate(KNOWN_ECOSYSTEMS, start=1):
        print(f"    {index:>2}) {name:<{width}}  {description}")


def _prompt_ecosystem(current: str) -> str | None:
    """Return a new ecosystem string, or ``None`` if the user kept the current.

    Accepts either the numeric index from the list or the ecosystem name
    typed directly. Unknown names are accepted with a warning so a future
    GitHub ecosystem still works without a code change.
    """
    _print_ecosystems()
    raw = input(f"  ecosystem [{current}] (number or name): ").strip()
    if not raw:
        return None
    if raw.isdigit():
        idx = int(raw)
        if 1 <= idx <= len(KNOWN_ECOSYSTEMS):
            return KNOWN_ECOSYSTEMS[idx - 1][0]
        print(f"  invalid number: {raw}")
        return None
    name = raw.lower()
    if not _ECOSYSTEM_RE.fullmatch(name):
        print(
            f"  invalid: {raw!r} must match ^[a-z0-9_-]{{1,32}}$ "
            "(blocks path-traversal in cache/zip filenames)"
        )
        return None
    if name not in ECOSYSTEM_NAMES:
        print(f"  warning: {name!r} is not in the known list; using it anyway")
    return name


def _configure(cfg: Config) -> None:
    new_eco = _prompt_ecosystem(cfg.ecosystem)
    if new_eco:
        cfg.ecosystem = new_eco
    out = input(f"  output dir [{cfg.out_dir}]: ").strip()
    if out:
        cfg.out_dir = Path(out)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vulnaway",
        description=(
            "Download GitHub-reviewed security advisories, zip them by "
            "severity, and emit a CSV annotated with the CISA KEV flag."
        ),
    )
    p.add_argument(
        "--ecosystem",
        default="pip",
        help=(
            "advisory ecosystem (default: pip). "
            "Run with --list-ecosystems to see all supported values."
        ),
    )
    p.add_argument("--out", type=Path, default=Path("out"), help="output directory")
    p.add_argument(
        "--all",
        action="store_true",
        help="non-interactive: fetch -> zips -> csv, then exit",
    )
    p.add_argument(
        "--list-ecosystems",
        action="store_true",
        help="print the GitHub Advisory ecosystems VulnAway knows about and exit",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.list_ecosystems:
        _print_ecosystems()
        return 0
    try:
        cfg = Config(ecosystem=args.ecosystem, out_dir=args.out)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.all:
        _do_fetch(cfg)
        _do_zips(cfg)
        _do_csv(cfg)
        return 0
    _menu_loop(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
