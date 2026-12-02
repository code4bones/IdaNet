from __future__ import annotations

import unittest

from idasrv.errors import INVALID_PARAMS, RpcError
from idasrv.util import (
    b64decode,
    b64encode,
    filter_rows,
    get_regex,
    json_safe,
    parse_address,
    parse_event_list,
    parse_int,
    regex_search,
    regex_search_any,
)


class UtilTests(unittest.TestCase):
    def test_parse_int_accepts_hex_strings(self) -> None:
        self.assertEqual(parse_int("0x10", "x"), 16)
        self.assertEqual(parse_int(7.0, "x"), 7)

    def test_parse_int_rejects_bool_and_fraction(self) -> None:
        with self.assertRaises(RpcError):
            parse_int(True, "x")
        with self.assertRaises(RpcError):
            parse_int(1.5, "x")

    def test_parse_address_range(self) -> None:
        self.assertEqual(parse_address("0xffff"), 0xFFFF)
        with self.assertRaises(RpcError):
            parse_address(-1)

    def test_base64_roundtrip(self) -> None:
        self.assertEqual(b64decode(b64encode(b"\x00abc")), b"\x00abc")
        with self.assertRaises(RpcError):
            b64decode("%%%")

    def test_json_safe_bytes_and_nested(self) -> None:
        value = json_safe({"data": b"x", "items": (1, 2)})
        self.assertEqual(value["data"]["encoding"], "base64")
        self.assertEqual(value["items"], [1, 2])

    def test_event_list(self) -> None:
        self.assertEqual(parse_event_list(["a", "b"], {"x"}), {"a", "b"})
        with self.assertRaises(RpcError):
            parse_event_list([], {"x"})

    def test_regex_search_is_case_insensitive_and_unanchored(self) -> None:
        pattern = get_regex({"name_regex": "dialog::show"}, "name_regex")
        self.assertIsNotNone(pattern)
        self.assertTrue(regex_search(pattern, "SampleDialog::showText"))
        self.assertFalse(regex_search(pattern, "main"))
        self.assertTrue(regex_search_any(pattern, "main", "SampleDialog::showText"))

    def test_filter_rows_combines_fields(self) -> None:
        rows = [
            {"name": "SampleDialog::showText", "module": "SampleApp"},
            {"name": "SampleDialog::hide", "module": "libui.so"},
            {"name": "main", "module": "SampleApp"},
        ]
        result = filter_rows(
            rows,
            name=get_regex({"name_regex": "dialog"}, "name_regex"),
            module=get_regex({"module_regex": "sampleapp"}, "module_regex"),
        )
        self.assertEqual([row["name"] for row in result], ["SampleDialog::showText"])

    def test_invalid_regex_is_invalid_params(self) -> None:
        with self.assertRaises(RpcError) as raised:
            get_regex({"name_regex": "("}, "name_regex")
        self.assertEqual(raised.exception.code, INVALID_PARAMS)
        self.assertEqual(raised.exception.data, {"field": "name_regex"})


if __name__ == "__main__":
    unittest.main()
