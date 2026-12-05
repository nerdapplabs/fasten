"""The hand-written list checks in codegen.py: a list that is wrong must not
pass. Covers the redaction key lists and the C ABI error codes.

Run: python3 -m unittest spec/test_codegen.py
"""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import codegen  # noqa: E402

RUST = ("fasten-core", "static REDACT_PATTERNS: &[&str] = &[", "];",
        codegen._RUST_STR, codegen._plain)
JS = ("js", "const _DEFAULT_PATTERNS = [", "];", codegen._JS_REGEX, codegen._js_pattern)
SWIFT = ("swift", "let specs = [", "]", codegen._SWIFT_STR, codegen._swift_pattern)


def read(kind: tuple, body: str) -> list[str]:
    _, opens, closes, token, convert = kind
    with tempfile.TemporaryDirectory() as d:
        path = pathlib.Path(d) / "list"
        path.write_text(f"before\n{opens}\n{body}\n{closes}\nafter\n")
        return codegen.read_pattern_list(path, opens, closes, token, convert)


class ReadPatternList(unittest.TestCase):
    def test_reads_each_language(self) -> None:
        self.assertEqual(read(RUST, '    r"token",\n    r"[_-]pwd$",'), ["token", "[_-]pwd$"])
        self.assertEqual(read(JS, "\t/token/i,\n\t/[_-]pwd$/i,"), ["token", "[_-]pwd$"])
        self.assertEqual(read(SWIFT, '"token", "[_-]pwd\\\\z",'), ["token", "[_-]pwd$"])

    def test_two_patterns_on_a_line(self) -> None:
        self.assertEqual(read(RUST, '    r"token", r"cookie",'), ["token", "cookie"])

    def test_a_pattern_only_in_a_comment_does_not_count(self) -> None:
        self.assertEqual(read(RUST, '    r"session[_-]?id", // r"cookie",'), ["session[_-]?id"])
        self.assertEqual(read(JS, "\t/session[_-]?id/i, // was /cookie/i"), ["session[_-]?id"])
        self.assertEqual(read(SWIFT, '"[_-]pwd\\\\z", // "passphrase",'), ["[_-]pwd$"])

    def test_block_comments_do_not_count(self) -> None:
        self.assertEqual(read(RUST, '    /* r"token", */ r"cookie",'), ["cookie"])
        self.assertEqual(read(JS, "\t/* /token/i, */\n\t/cookie/i,"), ["cookie"])
        self.assertEqual(read(SWIFT, '/*\n"token",\n*/ "cookie",'), ["cookie"])

    def test_js_needs_exactly_the_i_flag(self) -> None:
        for bad in ("/token/ig,", "/dsn$/im,", "/token/g,", "/token/,"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                read(JS, "\t" + bad)

    def test_swift_must_write_z_not_dollar(self) -> None:
        with self.assertRaises(ValueError):
            read(SWIFT, '"dsn$",')

    def test_opening_line_must_appear_once(self) -> None:
        _, opens, closes, token, convert = RUST
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "list"
            path.write_text(f"{opens}\n{closes}\n{opens}\n{closes}\n")
            with self.assertRaises(ValueError):
                codegen.read_pattern_list(path, opens, closes, token, convert)

    def test_missing_closing_line(self) -> None:
        _, opens, closes, token, convert = RUST
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "list"
            path.write_text(f'{opens}\n    r"token",\n')
            with self.assertRaises(ValueError):
                codegen.read_pattern_list(path, opens, closes, token, convert)


class RepoLists(unittest.TestCase):
    def test_the_repo_passes(self) -> None:
        self.assertEqual(codegen.check_pattern_lists(codegen.load_spec()), 0)
        self.assertEqual(codegen.check_error_codes(), 0)


CATALOG = ("ErrInvalidKey", "ErrIdMismatch", "ErrDomainMismatch", "ErrDuplicateCode")
OTHER = ("Ok", "ErrBackend", "ErrBadTable", "ErrBadJson", "ErrNullArg", "ErrBadBackend",
         "ErrDrainerStopped", "ErrUnknown")
ERROR_RS = """
/// Typed error codes.
pub enum FastenErrorCode {
    Ok              = 0,
    ErrBackend      = 1,   // backend error
    ErrBadTable     = 2,
    ErrBadJson      = 3,
    ErrNullArg      = 4,
    ErrBadBackend   = 5,
    ErrInvalidKey   = 6,
    ErrIdMismatch   = 7,
    ErrDomainMismatch = 8,
    ErrDuplicateCode  = 9,
    ErrDrainerStopped = 10,
    ErrUnknown      = 99,
}
"""


class ErrorCodes(unittest.TestCase):
    def setUp(self) -> None:
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = pathlib.Path(d.name)
        # The fixture's own variants, so adding a real one to codegen.py does
        # not break these tests.
        for p in (mock.patch.object(codegen, "ROOT", self.dir),
                  mock.patch.object(codegen, "CATALOG_ERRORS", CATALOG),
                  mock.patch.object(codegen, "OTHER_ERRORS", OTHER)):
            p.start()
            self.addCleanup(p.stop)
        self.set_error_rs(ERROR_RS)

    def set_error_rs(self, body: str) -> None:
        path = self.dir / "error.rs"
        path.write_text(body)
        p = mock.patch.object(codegen, "ERROR_RS", path)
        p.start()
        self.addCleanup(p.stop)

    def read(self, text: str, opens: str | None = None, closes: str | None = None,
             tokens: tuple = (codegen._C_ENUM, codegen._C_DEFINE),
             loose: object = codegen._C_LOOSE, to_c: object = codegen._c_name) -> dict:
        path = self.dir / "copy"
        path.write_text(text)
        return codegen.read_error_copy(path, opens, closes, tokens, loose, to_c)

    def check(self, text: str, complete: bool = False, kind: str = "c") -> int:
        path = self.dir / "copy"
        path.write_text(text)
        entry = {
            "c": ("copy", path, None, None, (codegen._C_ENUM, codegen._C_DEFINE),
                  codegen._C_LOOSE, codegen._c_name, complete),
            "js": ("copy", path, "const ERR = {", "};", (codegen._JS_KEY,), None,
                   codegen._js_name, complete),
            "cpp": ("copy", path, None, None, (codegen._CPP_KERR, codegen._CPP_KERR_BRACE),
                    codegen._CPP_LOOSE,
                    codegen._cpp_name, complete),
        }[kind]
        with mock.patch.object(codegen, "ERROR_CODE_COPIES", [entry]), \
                mock.patch.object(codegen, "python_hand_copies", lambda: []):
            return codegen.check_error_codes()

    # FastenErrorCode in error.rs

    def test_reads_the_enum(self) -> None:
        codes = codegen.read_error_codes()
        self.assertEqual(codes["ErrDuplicateCode"], 9)
        self.assertEqual(codes["ErrUnknown"], 99)
        self.assertEqual(len(codes), 12)

    def test_a_new_variant_must_be_classified(self) -> None:
        self.set_error_rs(ERROR_RS.replace("    ErrUnknown", "    ErrNewThing     = 11,\n    ErrUnknown"))
        with self.assertRaisesRegex(ValueError, "ErrNewThing"):
            codegen.read_error_codes()

    def test_a_removed_variant_is_named(self) -> None:
        self.set_error_rs(ERROR_RS.replace("    ErrDrainerStopped = 10,\n", ""))
        with self.assertRaisesRegex(ValueError, "ErrDrainerStopped"):
            codegen.read_error_codes()

    def test_a_variant_without_a_value_is_refused(self) -> None:
        self.set_error_rs(ERROR_RS.replace("    ErrUnknown      = 99,", "    ErrUnknown,"))
        with self.assertRaisesRegex(ValueError, "unexpected line"):
            codegen.read_error_codes()

    def test_a_variant_in_a_block_comment_does_not_count(self) -> None:
        self.set_error_rs(ERROR_RS.replace("    ErrUnknown", "    /* ErrOld = 50, */\n    ErrUnknown"))
        self.assertNotIn("ErrOld", codegen.read_error_codes())

    def test_the_enum_must_appear_once_and_close(self) -> None:
        for body, msg in ((ERROR_RS + ERROR_RS, "expected one"),
                          (ERROR_RS.replace("pub enum", "enum"), "expected one"),
                          (ERROR_RS.replace("}\n", ""), "no closing")):
            with self.subTest(msg=msg):
                self.set_error_rs(body)
                with self.assertRaisesRegex(ValueError, msg):
                    codegen.read_error_codes()

    def test_snake_upper(self) -> None:
        self.assertEqual(codegen.snake_upper("Ok"), "OK")
        self.assertEqual(codegen.snake_upper("ErrIdMismatch"), "ERR_ID_MISMATCH")
        self.assertEqual(codegen.snake_upper("ErrBadJson"), "ERR_BAD_JSON")

    def test_generated_python_names_every_code(self) -> None:
        out = codegen.gen_python_errors({})
        self.assertIn("ERR_DRAINER_STOPPED = 10", out)
        self.assertIn("    ERR_DUPLICATE_CODE,", out)
        self.assertNotIn("    ERR_BACKEND,", out)

    # Reading a copy

    def test_c_prose_and_trailing_comments_do_not_count(self) -> None:
        text = (" * gets FASTEN_ERR_NULL_ARG = 4 when the cutoff is bad\n"
                "    FASTEN_ERR_BACKEND   = 1,   /**< Backend error. FASTEN_ERR_X */\n"
                "/*\nFASTEN_ERR_BAD_TABLE = 7,\n*/\n"
                "// #define FASTEN_ERR_DUPLICATE_CODE 8\n")
        self.assertEqual(self.read(text), {"FASTEN_ERR_BACKEND": 1})

    def test_js_block(self) -> None:
        text = ("before\nconst ERR = {\n\tINVALID_KEY: 6, // key\n\t// ID_MISMATCH: 5,\n"
                "\tDUPLICATE_CODE: 9,\n};\nDOMAIN_MISMATCH: 1,\n")
        got = self.read(text, "const ERR = {", "};", (codegen._JS_KEY,), None, codegen._js_name)
        self.assertEqual(got, {"FASTEN_ERR_INVALID_KEY": 6, "FASTEN_ERR_DUPLICATE_CODE": 9})

    def test_a_js_line_it_cannot_read_fails(self) -> None:
        for line in ('\t"ID_MISMATCH": 7,', "\tDOMAIN_MISMATCH: 0x8,", "\tDuplicate_Code: 9,"):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "can't read"):
                self.read(f"const ERR = {{\n\tINVALID_KEY: 6,\n{line}\n}};\n", "const ERR = {", "};",
                          (codegen._JS_KEY,), None, codegen._js_name)

    def test_cpp_constant(self) -> None:
        got = self.read("    static constexpr int32_t kErrDrainerStopped = 10;\n"
                        "    // was: static constexpr int32_t kErrDrainerStopped = 11;\n",
                        tokens=(codegen._CPP_KERR,), loose=codegen._CPP_LOOSE,
                        to_c=codegen._cpp_name)
        self.assertEqual(got, {"FASTEN_ERR_DRAINER_STOPPED": 10})

    def test_a_definition_it_cannot_read_fails(self) -> None:
        for text, tokens, loose in (
                ("#define FASTEN_ERR_BACKEND (1)\n", (codegen._C_ENUM, codegen._C_DEFINE), codegen._C_LOOSE),
                ("static const int kErrBadJson = 3;\n", (codegen._CPP_KERR,), codegen._CPP_LOOSE)):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "can't read"):
                self.read(text, tokens=tokens, loose=loose)

    def test_a_value_that_is_not_one_number_fails(self) -> None:
        c = ((codegen._C_ENUM, codegen._C_DEFINE), codegen._C_LOOSE)
        cpp = ((codegen._CPP_KERR, codegen._CPP_KERR_BRACE), codegen._CPP_LOOSE)
        for text, (tokens, loose) in (
                ("    FASTEN_ERR_BAD_BACKEND = 5 + 1,\n", c),
                ("    FASTEN_OK = 0x42,\n", c),
                ("#define FASTEN_ERR_BAD_JSON 3+1\n", c),
                ("#define FASTEN_ERR_BAD_JSON 0x3\n", c),
                ("static constexpr int32_t kErrBadJson = 3 + 1;\n", cpp),
                ("static constexpr int32_t kErrBadJson{3 + 1};\n", cpp)):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "can't read"):
                self.read(text, tokens=tokens, loose=loose)

    def test_cpp_brace_init_is_read_and_a_comparison_is_not_a_definition(self) -> None:
        got = self.read("static constexpr int32_t kErrBadJson{3};\n"
                        "    if (kErrUnknown == rc) return;\n",
                        tokens=(codegen._CPP_KERR, codegen._CPP_KERR_BRACE),
                        loose=codegen._CPP_LOOSE, to_c=codegen._cpp_name)
        self.assertEqual(got, {"FASTEN_ERR_BAD_JSON": 3})
        self.assertEqual(self.check("static constexpr int32_t kErrBadJson{4};\n", kind="cpp"), 1)

    def test_a_name_defined_twice_fails(self) -> None:
        with self.assertRaisesRegex(ValueError, "more than once"):
            self.read("#define FASTEN_ERR_DUPLICATE_CODE 8\n    FASTEN_ERR_DUPLICATE_CODE = 9,\n")

    def test_block_lines_must_appear_once_and_close(self) -> None:
        for text, msg in (("nothing\n", "expected one"),
                          ("const ERR = {\n};\nconst ERR = {\n};\n", "expected one"),
                          ("const ERR = {\n\tINVALID_KEY: 6,\n", "no closing")):
            with self.subTest(msg=msg), self.assertRaisesRegex(ValueError, msg):
                self.read(text, "const ERR = {", "};", (codegen._JS_KEY,), None, codegen._js_name)

    # check_error_codes

    def test_a_wrong_value_fails(self) -> None:
        self.assertEqual(self.check("#define FASTEN_ERR_DUPLICATE_CODE  8\n"), 1)
        self.assertEqual(self.check("const ERR = {\n\tDUPLICATE_CODE: 8,\n};\n", kind="js"), 1)
        self.assertEqual(self.check("constexpr int32_t kErrDrainerStopped = 11;\n", kind="cpp"), 1)

    def test_a_name_that_is_not_a_code_fails(self) -> None:
        self.assertEqual(self.check("const ERR = {\n\tINVALID_KEYY: 6,\n};\n", kind="js"), 1)

    def test_a_partial_copy_passes_only_when_partial_is_allowed(self) -> None:
        text = "    FASTEN_OK = 0,\n#define FASTEN_ERR_DRAINER_STOPPED 10\n"
        self.assertEqual(self.check(text), 0)
        self.assertEqual(self.check(text, complete=True), 1)

    def test_a_copy_with_no_codes_fails(self) -> None:
        self.assertEqual(self.check("nothing here\n"), 1)

    def test_an_unreadable_copy_is_counted_not_raised(self) -> None:
        self.assertEqual(self.check("const ERR = {\n\tINVALID_KEY: 6,\n", kind="js"), 1)


class RepoErrorCodes(unittest.TestCase):
    def test_the_c_header_must_list_every_code(self) -> None:
        header = next(e for e in codegen.ERROR_CODE_COPIES if e[0] == "C header")
        self.assertIs(header[-1], True)

    def test_python_has_no_hand_copies(self) -> None:
        self.assertEqual(codegen.python_hand_copies(), [])

    def test_a_hand_copy_outside_the_block_is_found(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            py = root / "python" / "fasten" / "core_ffi.py"
            py.parent.mkdir(parents=True)
            src = (codegen.ROOT / "python" / "fasten" / "core_ffi.py").read_text()
            py.write_text(src + "\nERR_DRAINER_STOPPED = 11\n")
            with mock.patch.object(codegen, "ROOT", root):
                self.assertEqual(codegen.python_hand_copies(), ["ERR_DRAINER_STOPPED = 11"])

    def _hand_copies(self, extra: str) -> list[str]:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            py = root / "python" / "fasten" / "core_ffi.py"
            py.parent.mkdir(parents=True)
            src = (codegen.ROOT / "python" / "fasten" / "core_ffi.py").read_text()
            py.write_text(src + extra)
            with mock.patch.object(codegen, "ROOT", root):
                return codegen.python_hand_copies()

    def test_every_kind_of_binding_outside_the_block_is_found(self) -> None:
        for line in ("ERR_BAD_JSON: int = 88", "_CATALOG_CODES |= {3}",
                     "ERR_BAD_JSON, other = 88, 1", "from os import sep as ERR_BAD_JSON",
                     "if (ERR_BAD_JSON := 88): pass"):
            with self.subTest(line=line):
                self.assertEqual(self._hand_copies(f"\n{line}\n"), [line])

    def test_reading_a_constant_outside_the_block_is_not_a_copy(self) -> None:
        self.assertEqual(self._hand_copies("\nx = ERR_BAD_JSON\nprint(_CATALOG_CODES)\n"), [])

    def test_a_core_ffi_that_does_not_parse_fails_the_check(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            py = root / "python" / "fasten" / "core_ffi.py"
            py.parent.mkdir(parents=True)
            py.write_text("def broken(:\n")
            with mock.patch.object(codegen, "ROOT", root), \
                    mock.patch.object(codegen, "ERROR_CODE_COPIES", []):
                self.assertEqual(codegen.check_error_codes(), 1)


class StoreSchema(unittest.TestCase):
    """fasten-core's tables, generated from spec/store-schema.json."""

    def test_declarations_per_backend(self) -> None:
        out = codegen.gen_store_schema({})
        self.assertIn('name: "monotonic_seq", sqlite: "INTEGER NOT NULL DEFAULT 0", '
                      'postgres: "BIGINT NOT NULL DEFAULT 0", added: false', out)
        self.assertIn('name: "pii_in_detail", sqlite: "INTEGER NOT NULL DEFAULT 0", '
                      'postgres: "SMALLINT NOT NULL DEFAULT 0", added: true', out)
        self.assertIn('name: "seq", sqlite: "INTEGER PRIMARY KEY AUTOINCREMENT", '
                      'postgres: "BIGSERIAL PRIMARY KEY", added: false', out)
        self.assertIn('suffix: "unshipped", columns: "shipped_at", filter: Some("shipped_at IS NULL")', out)

    def test_select_columns_follow_table_order(self) -> None:
        out = codegen.gen_store_schema({})
        self.assertIn('SELECT_COLUMNS: &str = "id,wire_version,origin_id,monotonic_seq,', out)
        self.assertIn(',prev_hash,hash,canonical_form_id,detail_salt,detail_commitment";', out)

    def test_an_unknown_type_is_refused(self) -> None:
        with self.assertRaises(KeyError):
            codegen._store_column({"name": "x", "type": "uuid", "null": True})


if __name__ == "__main__":
    unittest.main()
