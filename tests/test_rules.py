# SPDX-License-Identifier: MPL-2.0
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / "scripts/build-rules.py"
spec = importlib.util.spec_from_file_location("build_rules", path)
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)


class RuleSyntaxTest(unittest.TestCase):
    def test_rule_release_version(self):
        for version in ("2026.11.29", "2026.11.29a", "2026.11.29z", "2024.02.29"):
            self.assertEqual(rules.rule_version(version), version)
        for version in ("2026.1.29", "2026.02.29", "2026.04.31", "2026.11.29A", "2026.11.29aa"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                rules.rule_version(version)

    def test_normalize_domain_at_build_time(self):
        self.assertEqual(rules.domain("例子.测试."), "xn--fsqu00a.xn--0zwm56d")
        self.assertEqual(rules.domain("Example.COM."), "example.com")

    def test_does_not_convert_context_rules_to_suffixes(self):
        for value in ("||example.com^", "example.com/banner", "example.com$script", "com", "x.123"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                rules.domain(value)

    def test_overlaps_respect_label_boundaries(self):
        self.assertTrue(rules.overlaps("child.example.com", "example.com"))
        self.assertFalse(rules.overlaps("otherexample.com", "example.com"))

    def test_suffix_compaction(self):
        self.assertEqual(
            rules.compact_suffixes({"a.example.com", "example.com", "notexample.com"}),
            ["example.com", "notexample.com"],
        )

    def test_next_version_advances_date_and_same_day_suffix(self):
        self.assertEqual(rules.next_version("2026.12.20", ""), "2026.12.20")
        self.assertEqual(rules.next_version("2026.12.20", "2026.11.29"), "2026.12.20")
        self.assertEqual(rules.next_version("2026.12.20", "2026.12.20"), "2026.12.20a")
        self.assertEqual(rules.next_version("2026.12.20", "2026.12.20a"), "2026.12.20b")
        with self.assertRaises(ValueError):
            rules.next_version("2026.12.19", "2026.12.20")
        with self.assertRaises(ValueError):
            rules.next_version("2026.12.20", "2026.12.20z")
