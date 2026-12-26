import unittest

from actx_lib.filters import ascii_table_filter
from actx_lib.redaction import _is_secret_key


class SqlTableMaskTests(unittest.TestCase):
    def mask(self, text):
        return ascii_table_filter.mask_tables(text, _is_secret_key)

    def test_cells_remain_distinguishable_and_rows_remain_verbatim(self):
        table = (
            "+-------+-------+-------------+\r\n"
            "| left  | right | token_count |\r\n"
            "+-------+-------+-------------+\r\n"
            "| x,y   | z     | 11          |\r\n"
            "| x     | y,z   | 007         |\r\n"
            "| x     | y,z   | 007         |\r\n"
            "| NULL  |   z   |             |\r\n"
            "+-------+-------+-------------+"
        )
        self.assertEqual(self.mask(table), table)

    def test_framed_secret_pipes_stay_inside_their_cells(self):
        prefix = (
            "+-------+----------+----------+\n"
            "| note  | password | quantity |\n"
            "+-------+----------+----------+\n"
        )
        footer = "+-------+----------+----------+\n"
        table = prefix + "| x|y   | a|b      | 07       |\n" + footer
        masked = prefix + "| x|y   | ***      | 07       |\n" + footer
        self.assertEqual(self.mask(table), masked)

    def test_aligned_secret_columns_preserve_non_secret_layout(self):
        table = (
            " token_count | password | note\r\n"
            "-------------+----------+--------\r\n"
            "         007 | localval |   x  \r\n"
            "         007 | localval |   x  \r\n"
            "(2 rows)\r\n"
        )
        self.assertEqual(self.mask(table), table.replace("localval", "***     "))

    def test_unicode_box_preserves_display_columns_and_types(self):
        box = (
            "┌──────┬──────────┬─────┐\n"
            "│ name │ password │ id  │\n"
            "│ text │   text   │ int │\n"
            "├──────┼──────────┼─────┤\n"
            "│ 日本 │ 秘密     │ 007 │\n"
            "└──────┴──────────┴─────┘\n"
        )
        self.assertEqual(self.mask(box), box.replace("秘密", "*** "))

    def test_zero_row_and_multiple_tables(self):
        plain = "+------+\n| name |\n+------+\n+------+\n"
        secret = (
            "+----------+\n| password |\n+----------+\n"
            "| abc12345 |\n+----------+\n"
        )
        both = plain + "NOTICE: table below\n" + secret + "INSERT 0 1\n"
        self.assertEqual(self.mask(both), both.replace("abc12345", "***     "))

    def test_malformed_sensitive_layout_raises(self):
        header = "+----+----------+\n| id | password |\n+----+----------+\n"
        malformed = (
            header + "|  1 | unknown\n+----+----------+\n",
            header + "unknown |  1 |\n+----+----------+\n",
            header + "|  1 | unknown  |\n",
            " id | password\n----+----------\n  1 | unknown\n(2 rows)\n",
        )
        for table in malformed:
            with self.subTest(table=table), self.assertRaises(ValueError):
                self.mask(table)

    def test_plain_and_malformed_nonsensitive_text_unchanged(self):
        for text in (
            "",
            "plain text\n| a |\n+----+\n",
            " id | name\n----+------\r\n  1 | alice\n(1 row)",
            "+----+-----+\n| id | val |\n+----+-----+\n|  1 | broken\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.mask(text), text)


if __name__ == "__main__":
    unittest.main()
