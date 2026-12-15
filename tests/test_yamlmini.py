"""Tests for the dependency-free YAML subset parser."""

from __future__ import annotations

import unittest

from netdiff.errors import ParseError
from netdiff.yamlmini import parse_yaml


class ScalarTests(unittest.TestCase):
    def test_plain_scalars(self):
        self.assertEqual(
            parse_yaml(
                "name: web01\ncount: 42\nnegative: -7\nplus: +3\nenabled: true\n"
                "disabled: false\nnothing: null\ntilde: ~\nempty:\n"
            ),
            {
                "name": "web01",
                "count": 42,
                "negative": -7,
                "plus": 3,
                "enabled": True,
                "disabled": False,
                "nothing": None,
                "tilde": None,
                "empty": None,
            },
        )

    def test_strings_that_look_like_numbers_or_bools_stay_strings(self):
        self.assertEqual(
            parse_yaml('a: "42"\nb: \'true\'\nc: "null"\nd: 10.0.0.1\ne: 0x10\nf: 1_000\n'),
            {"a": "42", "b": "true", "c": "null", "d": "10.0.0.1", "e": "0x10", "f": "1_000"},
        )

    def test_double_quoted_escapes(self):
        self.assertEqual(
            parse_yaml('a: "line\\nnext"\nb: "tab\\there"\nc: "quote\\"x"\nd: "back\\\\slash"\n'),
            {"a": "line\nnext", "b": "tab\there", "c": 'quote"x', "d": "back\\slash"},
        )

    def test_single_quoted_strings_and_escaped_quote(self):
        self.assertEqual(
            parse_yaml("a: 'it''s'\nb: 'back\\slash'\nc: 'has # hash'\n"),
            {"a": "it's", "b": "back\\slash", "c": "has # hash"},
        )

    def test_empty_quoted_strings(self):
        self.assertEqual(parse_yaml("a: \"\"\nb: ''\n"), {"a": "", "b": ""})

    def test_colon_inside_plain_scalar(self):
        self.assertEqual(
            parse_yaml("url: http://example.test:8080/x\n"), {"url": "http://example.test:8080/x"}
        )

    def test_colon_followed_by_space_splits_key(self):
        self.assertEqual(parse_yaml("a: b: c\n"), {"a": "b: c"})

    def test_hash_inside_plain_scalar_without_space(self):
        self.assertEqual(parse_yaml("color: a#b\n"), {"color": "a#b"})

    def test_comments_and_blank_lines(self):
        text = "# leading comment\n\nname: web01  # trailing\n# another\nvalue: 2\n"
        self.assertEqual(parse_yaml(text), {"name": "web01", "value": 2})

    def test_comment_character_inside_quotes_is_kept(self):
        self.assertEqual(parse_yaml('label: "a # b"\n'), {"label": "a # b"})

    def test_root_scalar(self):
        self.assertEqual(parse_yaml("42\n"), 42)
        self.assertEqual(parse_yaml('"hello"\n'), "hello")

    def test_utf8_strings(self):
        self.assertEqual(parse_yaml("city: Slaný\n"), {"city": "Slaný"})


class MappingTests(unittest.TestCase):
    def test_nested_mappings(self):
        text = "hosts:\n  web01:\n    eth0:\n      mtu: 1500\n      state: up\n"
        self.assertEqual(
            parse_yaml(text),
            {"hosts": {"web01": {"eth0": {"mtu": 1500, "state": "up"}}}},
        )

    def test_quoted_keys(self):
        self.assertEqual(parse_yaml("\"a b\": 1\n'c': 2\n"), {"a b": 1, "c": 2})

    def test_quoted_key_with_colon(self):
        self.assertEqual(parse_yaml('"a:b": 1\n'), {"a:b": 1})

    def test_empty_mapping_value_followed_by_sibling(self):
        self.assertEqual(parse_yaml("a:\nb: 1\n"), {"a": None, "b": 1})

    def test_mapping_value_on_next_line(self):
        self.assertEqual(parse_yaml("a:\n  b: 1\nc: 2\n"), {"a": {"b": 1}, "c": 2})

    def test_deeper_nested_block(self):
        self.assertEqual(parse_yaml("a:\n    b: 1\n"), {"a": {"b": 1}})

    def test_nested_sequence_under_key(self):
        self.assertEqual(
            parse_yaml("items:\n  - one\n  - two\nnext: 3\n"),
            {"items": ["one", "two"], "next": 3},
        )

    def test_sequence_of_mappings_with_continuation_keys(self):
        text = "routes:\n  - destination: 0.0.0.0/0\n    gateway: 10.0.0.1\n  - destination: 10.0.0.0/24\n"
        self.assertEqual(
            parse_yaml(text),
            {
                "routes": [
                    {"destination": "0.0.0.0/0", "gateway": "10.0.0.1"},
                    {"destination": "10.0.0.0/24"},
                ]
            },
        )

    def test_sequence_of_mappings_with_nested_child_key(self):
        text = "items:\n  - name: one\n    tags:\n      - a\n      - b\n  - name: two\n"
        self.assertEqual(
            parse_yaml(text),
            {"items": [{"name": "one", "tags": ["a", "b"]}, {"name": "two"}]},
        )

    def test_sequence_item_with_empty_nested_block(self):
        self.assertEqual(parse_yaml("items:\n  -\n  - a\n"), {"items": [None, "a"]})

    def test_dash_inside_scalar_is_not_a_sequence(self):
        self.assertEqual(parse_yaml("a: -5\nb: 1\n"), {"a": -5, "b": 1})

    def test_root_sequence(self):
        self.assertEqual(parse_yaml("- one\n- two\n"), ["one", "two"])

    def test_document_without_trailing_newline(self):
        self.assertEqual(parse_yaml("a: 1"), {"a": 1})


class FlowTests(unittest.TestCase):
    def test_flow_list(self):
        self.assertEqual(parse_yaml("a: [1, two, true, null]\n"), {"a": [1, "two", True, None]})

    def test_empty_flow_list_and_mapping(self):
        self.assertEqual(parse_yaml("a: []\nb: {}\n"), {"a": [], "b": {}})

    def test_flow_list_without_spaces(self):
        self.assertEqual(parse_yaml("a: [10.0.0.1/8,::1/128]\n"), {"a": ["10.0.0.1/8", "::1/128"]})

    def test_flow_list_trailing_comma_is_allowed(self):
        self.assertEqual(parse_yaml("a: [1, 2,]\n"), {"a": [1, 2]})

    def test_nested_flow_collections(self):
        self.assertEqual(parse_yaml("a: [[1, 2], {b: [3]}]\n"), {"a": [[1, 2], {"b": [3]}]})

    def test_flow_mapping(self):
        self.assertEqual(
            parse_yaml("a: {state: up, mtu: 1500}\n"), {"a": {"state": "up", "mtu": 1500}}
        )

    def test_flow_quoted_strings(self):
        self.assertEqual(
            parse_yaml('a: ["x, y", \'z]w\', "::1/128"]\n'),
            {"a": ["x, y", "z]w", "::1/128"]},
        )

    def test_flow_list_as_sequence_item(self):
        self.assertEqual(parse_yaml("- [a, b]\n- c\n"), [["a", "b"], "c"])

    def test_flow_mapping_as_sequence_item(self):
        self.assertEqual(parse_yaml("- {a: 1}\n- {b: 2}\n"), [{"a": 1}, {"b": 2}])

    def test_flow_list_in_compact_sequence_mapping(self):
        self.assertEqual(
            parse_yaml('- name: x\n  addresses: [10.0.0.1/24, "::1/128"]\n'),
            [{"name": "x", "addresses": ["10.0.0.1/24", "::1/128"]}],
        )


class ErrorTests(unittest.TestCase):
    def assert_error(self, text: str, fragment: str) -> ParseError:
        with self.assertRaises(ParseError) as ctx:
            parse_yaml(text)
        self.assertIn(fragment, str(ctx.exception))
        return ctx.exception

    def test_empty_document(self):
        error = self.assert_error("\n# only a comment\n", "document is empty")
        self.assertEqual(str(error), "document is empty")

    def test_tab_indentation_rejected(self):
        self.assert_error("a:\n\tb: 1\n", "line 2: tabs are not allowed")

    def test_unexpected_root_indentation(self):
        self.assert_error("  a: 1\n", "line 1: unexpected indentation")

    def test_duplicate_key(self):
        error = self.assert_error("a: 1\na: 2\n", "line 2: duplicate key 'a'")
        self.assertIn("line 2", str(error))

    def test_duplicate_nested_key(self):
        self.assert_error("a:\n  b: 1\n  b: 2\n", "line 3: duplicate key 'b'")

    def test_missing_colon_in_mapping(self):
        self.assert_error("a: 1\nplain text\n", "line 2: expected 'key: value'")

    def test_sequence_item_where_mapping_key_expected(self):
        self.assert_error("a:\n  b: 1\n  - item\n", "line 3: expected a mapping key")

    def test_unterminated_double_quote(self):
        self.assert_error('a: "unterminated\n', "line 1: unterminated quoted string")

    def test_unterminated_single_quote(self):
        self.assert_error("a: 'nope\n", "line 1: unterminated quoted string")

    def test_unknown_double_quote_escape(self):
        self.assert_error('a: "bad \\q escape"\n', "line 1: unknown escape \\q")

    def test_text_after_quoted_string(self):
        self.assert_error('a: "x" y\n', "line 1: unexpected text after quoted string")

    def test_unsupported_feature_characters(self):
        for marker, fragment in (
            ("&anchor", "unsupported YAML feature"),
            ("*alias", "unsupported YAML feature"),
            ("!tag", "unsupported YAML feature"),
            ("|", "unsupported YAML feature"),
            (">", "unsupported YAML feature"),
        ):
            with self.subTest(marker=marker):
                self.assert_error("a: {}\n".format(marker), fragment)

    def test_unexpected_indentation_after_scalar(self):
        self.assert_error("a: 1\n  b: 2\n", "line 2: unexpected indentation")

    def test_unexpected_indentation_in_sequence(self):
        self.assert_error("a:\n  - one\n   - two\n", "unexpected indentation")

    def test_sequence_item_mapping_indentation_mismatch(self):
        self.assert_error("items:\n  - name: one\n     mtu: 2\n", "line 3: unexpected indentation")

    def test_flow_list_unterminated(self):
        self.assert_error("a: [1, 2\n", "expected ',' or ']' in flow list")

    def test_flow_mapping_missing_colon(self):
        self.assert_error("a: {b 1}\n", "expected ':'")

    def test_flow_mapping_trailing_text(self):
        self.assert_error("a: [1] extra\n", "unexpected text after value")

    def test_flow_mapping_duplicate_key(self):
        self.assert_error("a: {b: 1, b: 2}\n", "duplicate key 'b'")

    def test_flow_empty_key(self):
        self.assert_error("a: {: 1}\n", "empty mapping key in flow mapping")

    def test_flow_unexpected_end(self):
        self.assert_error("a: [1,\n", "unexpected end of value")

    def test_error_reports_source_line_not_raw_index(self):
        text = "a: 1\n\n# comment\nb: 2\nb: 3\n"
        self.assert_error(text, "line 5: duplicate key 'b'")

    def test_quoted_key_with_unknown_escape(self):
        self.assert_error('"a\\q": 1\n', "unknown escape \\q")
