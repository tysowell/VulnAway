"""Unit tests for vulnaway. No network calls."""

from __future__ import annotations

import csv
import json
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import vulnaway  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class ParseNextLinkTests(unittest.TestCase):
    def test_returns_next_url(self):
        header = (
            '<https://api.github.com/advisories?page=2>; rel="next", '
            '<https://api.github.com/advisories?page=10>; rel="last"'
        )
        self.assertEqual(
            vulnaway._parse_next_link(header),
            "https://api.github.com/advisories?page=2",
        )

    def test_no_next(self):
        self.assertIsNone(
            vulnaway._parse_next_link(
                '<https://api.github.com/advisories?page=1>; rel="prev"'
            )
        )

    def test_none(self):
        self.assertIsNone(vulnaway._parse_next_link(None))
        self.assertIsNone(vulnaway._parse_next_link(""))


class BucketingTests(unittest.TestCase):
    def setUp(self):
        self.advisories = load_fixture("advisories_sample.json")

    def test_buckets_match_spec(self):
        buckets = vulnaway.bucket_by_severity(self.advisories)
        # Four spec buckets are always present.
        for bucket in vulnaway.SEVERITY_BUCKETS:
            self.assertIn(bucket, buckets)
        self.assertEqual(len(buckets["critical"]), 1)
        self.assertEqual(len(buckets["high"]), 1)
        # "medium" is normalised to "moderate"
        self.assertEqual(len(buckets["moderate"]), 1)
        self.assertEqual(len(buckets["low"]), 1)
        # "unknown" is held in a separate skipped bucket, not silently lost.
        self.assertEqual(len(buckets["_skipped"]), 1)


class ZipWritingTests(unittest.TestCase):
    def test_writes_four_zips_one_advisory_each(self):
        import tempfile

        advisories = load_fixture("advisories_sample.json")
        buckets = vulnaway.bucket_by_severity(advisories)
        with tempfile.TemporaryDirectory() as td:
            out = vulnaway.write_zips(buckets, Path(td))
            for bucket in vulnaway.SEVERITY_BUCKETS:
                self.assertTrue(out[bucket].exists())
            with zipfile.ZipFile(out["critical"]) as zf:
                names = zf.namelist()
                self.assertEqual(names, ["GHSA-aaaa-bbbb-cccc.json"])
                payload = json.loads(zf.read(names[0]))
                self.assertEqual(payload["cve_id"], "CVE-2024-0001")


class CsvTests(unittest.TestCase):
    def test_csv_columns_and_kev_flag(self):
        import tempfile

        advisories = load_fixture("advisories_sample.json")
        kev = {v["cveID"] for v in load_fixture("kev_sample.json")["vulnerabilities"]}
        with tempfile.TemporaryDirectory() as td:
            path = vulnaway.write_csv(advisories, kev, Path(td) / "out.csv")
            with path.open(encoding="utf-8") as f:
                header = f.readline().strip().split(",")
            with path.open(encoding="utf-8") as f:
                rows = list(csv.DictReader(f))

        self.assertEqual(len(rows), len(advisories))
        # Header is exactly the documented column order.
        self.assertEqual(tuple(header), vulnaway.CSV_COLUMNS)

        by_ghsa = {r["ghsa_id"]: r for r in rows}
        # CVE-2024-0001 is in our KEV fixture -> flag "1"
        self.assertEqual(by_ghsa["GHSA-aaaa-bbbb-cccc"]["KEV"], "1")
        # The medium-severity one is not in KEV -> blank
        self.assertEqual(by_ghsa["GHSA-dddd-eeee-ffff"]["KEV"], "")
        # severity is normalised to spec buckets ("medium" -> "moderate")
        self.assertEqual(by_ghsa["GHSA-dddd-eeee-ffff"]["severity"], "moderate")
        # newlines in summary are flattened so CSV stays one-row-per-advisory
        self.assertNotIn("\n", by_ghsa["GHSA-dddd-eeee-ffff"]["summary"])

    def test_csv_handles_missing_fields(self):
        import tempfile

        advisories = [
            {"ghsa_id": "GHSA-x", "severity": "high"}
        ]
        with tempfile.TemporaryDirectory() as td:
            path = vulnaway.write_csv(advisories, set(), Path(td) / "x.csv")
            with path.open(encoding="utf-8") as f:
                row = next(csv.DictReader(f))
        self.assertEqual(row["ghsa_id"], "GHSA-x")
        self.assertEqual(row["cve_id"], "")
        self.assertEqual(row["KEV"], "")


class SafeUrlTests(unittest.TestCase):
    def test_allows_expected_https_host(self):
        # Should not raise.
        vulnaway._assert_safe_url(
            "https://api.github.com/advisories?page=2",
            (vulnaway.GITHUB_API_HOST,),
        )

    def test_rejects_file_scheme(self):
        with self.assertRaises(ValueError):
            vulnaway._assert_safe_url(
                "file:///etc/passwd", (vulnaway.GITHUB_API_HOST,)
            )

    def test_rejects_http_downgrade(self):
        with self.assertRaises(ValueError):
            vulnaway._assert_safe_url(
                "http://api.github.com/advisories",
                (vulnaway.GITHUB_API_HOST,),
            )

    def test_rejects_unexpected_host(self):
        with self.assertRaises(ValueError):
            vulnaway._assert_safe_url(
                "https://evil.example.com/advisories",
                (vulnaway.GITHUB_API_HOST,),
            )


class SafeEntryNameTests(unittest.TestCase):
    def test_clean_ghsa_passes_through(self):
        self.assertEqual(
            vulnaway._safe_entry_name("GHSA-aaaa-bbbb-cccc", "fallback"),
            "GHSA-aaaa-bbbb-cccc",
        )

    def test_path_traversal_is_neutralised(self):
        name = vulnaway._safe_entry_name("../../etc/passwd", "fallback")
        self.assertNotIn("..", name)
        self.assertNotIn("/", name)
        self.assertNotIn("\\", name)

    def test_empty_falls_back(self):
        self.assertEqual(vulnaway._safe_entry_name("", "advisory-0"), "advisory-0")
        self.assertEqual(vulnaway._safe_entry_name(None, "advisory-1"), "advisory-1")

    def test_collision_resolution_inside_archive(self):
        import tempfile

        advisories = [
            {"ghsa_id": "../../same", "severity": "high"},
            {"ghsa_id": "../../same", "severity": "high"},
        ]
        buckets = vulnaway.bucket_by_severity(advisories)
        with tempfile.TemporaryDirectory() as td:
            written = vulnaway.write_zips(buckets, Path(td))
            with zipfile.ZipFile(written["high"]) as zf:
                names = zf.namelist()
        self.assertEqual(len(names), 2)
        self.assertEqual(len(set(names)), 2)  # unique
        for n in names:
            self.assertNotIn("..", n)
            self.assertNotIn("/", n)


class CsvInjectionTests(unittest.TestCase):
    def test_formula_prefix_is_neutralised(self):
        adv = [{
            "ghsa_id": "GHSA-x",
            "severity": "high",
            "summary": "=cmd|'/c calc'!A1",
        }]
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            path = vulnaway.write_csv(adv, set(), Path(td) / "x.csv")
            with path.open(encoding="utf-8") as f:
                row = next(csv.DictReader(f))
        # Leading "=" defused with a single quote so spreadsheets treat it as text.
        self.assertTrue(row["summary"].startswith("'="))

    def test_safe_text_is_unchanged(self):
        self.assertEqual(vulnaway._csv_safe("hello"), "hello")
        self.assertEqual(vulnaway._csv_safe(""), "")
        self.assertEqual(vulnaway._csv_safe(None), "")


class ConfigZipDirTests(unittest.TestCase):
    def test_zip_dir_is_per_ecosystem(self):
        # Per-ecosystem segmentation is what makes the Inventory view
        # meaningful for ZIPs; without it, building zips for "pip" then
        # "npm" silently overwrote the earlier set in the same folder.
        pip = vulnaway.Config(ecosystem="pip", out_dir=Path("out"))
        npm = vulnaway.Config(ecosystem="npm", out_dir=Path("out"))
        self.assertNotEqual(pip.zip_dir, npm.zip_dir)
        self.assertEqual(pip.zip_dir, Path("out") / "zips" / "pip")
        self.assertEqual(npm.zip_dir, Path("out") / "zips" / "npm")


class InventoryTests(unittest.TestCase):
    def test_empty_out_dir_reports_nothing(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(vulnaway.inventory_all(Path(td)), [])

    def test_missing_out_dir_reports_nothing(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            # Pass a path that doesn't exist -- function must not crash.
            self.assertEqual(
                vulnaway.inventory_all(Path(td) / "does-not-exist"), []
            )

    def test_detects_fetch_csv_and_zips(self):
        import tempfile

        advisories = load_fixture("advisories_sample.json")
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            cfg = vulnaway.Config(ecosystem="pip", out_dir=out_dir)

            # 1) Write a fetch cache
            vulnaway.save_cached_advisories(advisories, cfg)
            # 2) Write a CSV
            vulnaway.write_csv(advisories, set(), cfg.csv_file)
            # 3) Write per-ecosystem ZIPs
            buckets = vulnaway.bucket_by_severity(advisories)
            vulnaway.write_zips(buckets, cfg.zip_dir)

            statuses = vulnaway.inventory_all(out_dir)

        # Only one ecosystem has artifacts; it must be "pip".
        self.assertEqual(len(statuses), 1)
        s = statuses[0]
        self.assertEqual(s.ecosystem, "pip")
        self.assertTrue(s.cache_exists)
        self.assertEqual(s.cache_count, len(advisories))
        self.assertTrue(s.csv_exists)
        # All four spec buckets present (even empty ones still get a zip).
        self.assertEqual(
            set(s.zip_buckets_present), set(vulnaway.SEVERITY_BUCKETS)
        )
        self.assertTrue(s.has_all)

    def test_unknown_ecosystem_is_discovered(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            # Simulate a future GitHub ecosystem the curated list doesn't know.
            cfg = vulnaway.Config(ecosystem="cargoplus", out_dir=out_dir)
            vulnaway.save_cached_advisories([], cfg)
            statuses = vulnaway.inventory_all(out_dir)

        self.assertEqual([s.ecosystem for s in statuses], ["cargoplus"])
        self.assertTrue(statuses[0].cache_exists)
        self.assertFalse(statuses[0].csv_exists)
        self.assertEqual(statuses[0].zip_buckets_present, ())

    def test_corrupt_cache_does_not_crash(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            cfg = vulnaway.Config(ecosystem="pip", out_dir=out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            cfg.cache_file.write_text("{ not valid json", encoding="utf-8")

            statuses = vulnaway.inventory_all(out_dir)

        self.assertEqual(len(statuses), 1)
        # File is on disk so cache_exists must be true...
        self.assertTrue(statuses[0].cache_exists)
        # ...but count is unknown rather than raising.
        self.assertIsNone(statuses[0].cache_count)


class PackageSummaryTests(unittest.TestCase):
    def test_joins_packages(self):
        advisory = {
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "pip", "name": "a"},
                    "vulnerable_version_range": "< 1",
                },
                {
                    "package": {"ecosystem": "pip", "name": "b"},
                    "vulnerable_version_range": ">= 2, < 3",
                },
            ]
        }
        self.assertEqual(
            vulnaway._package_summary(advisory),
            "pip:a@< 1; pip:b@>= 2, < 3",
        )

    def test_empty(self):
        self.assertEqual(vulnaway._package_summary({}), "")


if __name__ == "__main__":
    unittest.main()
