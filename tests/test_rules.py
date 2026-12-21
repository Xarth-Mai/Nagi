# SPDX-License-Identifier: MPL-2.0
import importlib.util
import json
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
        self.assertEqual(rules.domain(".cn", allow_single=True), "cn")

    def test_does_not_convert_context_rules_to_suffixes(self):
        for value in ("||example.com^", "example.com/banner", "example.com$script", "com", "x.123"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                rules.domain(value)
        with self.assertRaises(ValueError):
            rules.domain("123", allow_single=True)

    def test_overlaps_respect_label_boundaries(self):
        self.assertTrue(rules.overlaps("child.example.com", "example.com"))
        self.assertFalse(rules.overlaps("otherexample.com", "example.com"))

    def test_suffix_compaction(self):
        self.assertEqual(
            rules.compact_suffixes({"a.example.com", "example.com", "notexample.com"}),
            ["example.com", "notexample.com"],
        )

    def test_parse_singbox_records_unconvertible_rules(self):
        payload = json.dumps({
            "version": 5,
            "rules": [
                {
                    "domain": ["exact.example.com"],
                    "domain_suffix": [".sub.example.com", "cn"],
                    "domain_keyword": ["tracker"],
                    "domain_regex": ["^ad[0-9]+\\."],
                }
            ],
        }).encode()
        exact, suffix, unconvertible = rules.parse_singbox_ruleset(payload, "fixture")
        self.assertEqual(exact, {"exact.example.com"})
        self.assertEqual(suffix, {"sub.example.com", "cn"})
        self.assertEqual(unconvertible, {"fixture:domain_keyword": 1, "fixture:domain_regex": 1})

    def test_parse_china46_collapses_dual_stack(self):
        raw = b"# comment\n1.0.1.0/24\n1.0.2.0/23\n2400:3200::/33\n2400:3200:8000::/33\n"
        c4, c6 = rules.parse_china46(raw)
        self.assertEqual(c4, ["1.0.1.0/24", "1.0.2.0/23"])
        self.assertEqual(c6, ["2400:3200::/32"])

    def test_resolve_routing_conflicts_and_longest_match(self):
        direct, proxy, conflicts, stats = rules.resolve_routing(
            d_exact={"same-ex.com", "ex-in-p.com", "keep-me.proxy.org", "redundant.cn"},
            d_suffix={"cn", "same-default-proxy.net", "ts.net", "download.example.com", "child.cn", "p-in-d.cn", "p-in-d.io"},
            p_exact={"same-ex.com", "p-in-d.cn", "p-in-d.io"},
            p_suffix={"example.com", "proxy.org", "same-default-proxy.net", "ts.net", "ex-in-p.com", "sub.cn"},
            direct_exceptions={"ts.net"},
        )
        # Exact same rule defaults to proxy unless explicitly listed in direct_exceptions.
        self.assertEqual(conflicts["exact_same_to_proxy"], ["same-ex.com"])
        self.assertEqual(conflicts["suffix_same_to_proxy"], ["same-default-proxy.net"])
        self.assertEqual(conflicts["suffix_same_to_direct"], ["ts.net"])
        # Cross-kind exact vs suffix becomes sub-only `*.` on the suffix side when uncompacted.
        self.assertEqual(conflicts["cross_kind_sub_only"], ["ex-in-p.com", "p-in-d.cn", "p-in-d.io"])
        self.assertIn("-.ex-in-p.com", direct)
        self.assertIn("*.ex-in-p.com", proxy)
        self.assertIn("-.p-in-d.cn", proxy)
        self.assertNotIn("*.p-in-d.cn", direct)  # covered by parent `cn`
        self.assertIn("-.p-in-d.io", proxy)
        self.assertIn("*.p-in-d.io", direct)
        # Parent/child overlap stays intact for longest-suffix-first matching.
        self.assertIn("example.com", proxy)
        self.assertIn("download.example.com", direct)
        self.assertIn("sub.cn", proxy)
        # Redundant same-side child suffix and exact are pruned.
        self.assertNotIn("child.cn", direct)
        self.assertNotIn("-.redundant.cn", direct)
        self.assertIn("-.keep-me.proxy.org", direct)
        self.assertIn("ts.net", direct)
        self.assertNotIn("ts.net", proxy)
        self.assertEqual(stats["direct_exact"], 2)
        self.assertEqual(stats["proxy_exact"], 3)

    def test_next_version_advances_date_and_same_day_suffix(self):
        self.assertEqual(rules.next_version("2026.12.20", ""), "2026.12.20")
        self.assertEqual(rules.next_version("2026.12.20", "2026.11.29"), "2026.12.20")
        self.assertEqual(rules.next_version("2026.12.20", "2026.12.20"), "2026.12.20a")
        self.assertEqual(rules.next_version("2026.12.20", "2026.12.20a"), "2026.12.20b")
        with self.assertRaises(ValueError):
            rules.next_version("2026.12.19", "2026.12.20")
        with self.assertRaises(ValueError):
            rules.next_version("2026.12.20", "2026.12.20z")
