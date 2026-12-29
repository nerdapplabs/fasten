"""The hand-written list checks in codegen.py: a list that is wrong must not
pass. Covers the redaction key lists, the C ABI error codes and the
fasten-core logic SDK source must not repeat.

Run: python3 -m unittest spec/test_codegen.py
"""
from __future__ import annotations

import collections
import pathlib
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import codegen  # noqa: E402

RUST = ("fasten-core", "static REDACT_PATTERNS: &[&str] = &[", "];",
        codegen._RUST_STR, codegen._plain)


def read(kind: tuple, body: str) -> list[str]:
    _, opens, closes, token, convert = kind
    with tempfile.TemporaryDirectory() as d:
        path = pathlib.Path(d) / "list"
        path.write_text(f"before\n{opens}\n{body}\n{closes}\nafter\n")
        return codegen.read_pattern_list(path, opens, closes, token, convert)


class ReadPatternList(unittest.TestCase):
    def test_reads_each_language(self) -> None:
        self.assertEqual(read(RUST, '    r"token",\n    r"[_-]pwd$",'), ["token", "[_-]pwd$"])

    def test_two_patterns_on_a_line(self) -> None:
        self.assertEqual(read(RUST, '    r"token", r"cookie",'), ["token", "cookie"])

    def test_a_pattern_only_in_a_comment_does_not_count(self) -> None:
        self.assertEqual(read(RUST, '    r"session[_-]?id", // r"cookie",'), ["session[_-]?id"])

    def test_block_comments_do_not_count(self) -> None:
        self.assertEqual(read(RUST, '    /* r"token", */ r"cookie",'), ["cookie"])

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


# (file, literal, how many times it occurs there, why the SDK keeps it).
LOGIC_ALLOWLIST = [
    ("python/fasten/engine.py", "audit_sync_fallback_failed", 1,
     "inline store with no queue: no core queue exists to report it (spec V-9, V-12)"),
    ("go/engine.go", "audit_sync_fallback_failed", 1,
     "storeFailed, an inline store outside any queue: no core queue exists to report it"),
    ("js/src/index.js", "audit_sync_fallback_failed", 1,
     "inline store when no queue takes the row: no core queue exists to report it"),
    ("swift/Sources/Fasten/Engine.swift", "audit_sync_fallback_failed", 1,
     "storeInline after the queue closed: no core queue exists to report it"),
    ("cpp/include/fasten.hpp", "audit_sync_fallback_failed", 2,
     "queue mode with no queue: no core queue exists to report it"),
    ("rust/src/engine.rs", "audit_sync_fallback_failed", 1,
     "store_unqueued: no core queue exists to report it"),
    ("go/engine.go", "audit_drain_abandoned", 1,
     "storeRefused: a row no queue took, with no core queue to report it"),
    ("go/engine.go", "audit_drain_stored_inline", 1,
     "storeRefused: a row no queue took, with no core queue to report it"),
    ("python/fasten/engine.py", "audit_drain_fork_during_insert", 1,
     "fork handling exists only in the host; fasten-core has no fork hook"),
    ("python/fasten/engine.py", "audit_drain_reinstall_failed", 1,
     "reopening the queue after fork failed: no core queue exists in the child"),
    ("python/fasten/redact.py", "_redact_failed", 1,
     "_NO_CORE_MARKER: the marker when libfasten_core cannot be loaded"),
    ("python/fasten/redact.py", "<unredactable>", 1,
     "_NO_CORE_MARKER: the marker when libfasten_core cannot be loaded"),
    ("cpp/include/fasten.hpp", "_truncated", 2,
     "is_core_marker_/field_json_value_: Fields hold strings, so core's marker is typed back"),
    ("cpp/include/fasten.hpp", "_truncated_bytes", 2,
     "is_core_marker_/field_json_value_: Fields hold strings, so core's marker is typed back"),
    ("cpp/include/fasten.hpp", "_redact_failed", 2,
     "is_core_marker_/field_json_value_: Fields hold strings, so core's marker is typed back"),
    ("swift/Sources/Fasten/Codes.swift", "retentionClass: RetentionClass = .medium", 1,
     "public Meta init default; core applies the catalog rules on register"),
    ("cpp/include/fasten.hpp", "retention_class = Retention::Long", 1,
     "declares fasten's own audit_row_redacted code, which core registers"),
    ("rust/src/lib.rs", "duplicate code", 1,
     "Error::DuplicateCode display text for core's refusal"),
    ("python/fasten/shim/stdlib.py", "_truncated", 1,
     "_keep_envelope: a caller's own redactor runs in Python, where core's envelope "
     "option cannot reach it, so its marker gets the sys envelope here"),
    ("python/fasten/shim/stdlib.py", "_redact_failed", 1,
     "_keep_envelope: a caller's own redactor runs in Python, where core's envelope "
     "option cannot reach it, so its marker gets the sys envelope here"),
    ("js/src/audit_queue.js", "audit_drain_dead_letter", 1,
     "_event counts core's dead-letter events for close()'s result"),
    ("swift/Sources/Fasten/QueueDrainer.swift", "audit_drain_dead_letter", 1,
     "handle counts core's dead-letter events for close's result"),
    ("swift/Sources/Fasten/Engine.swift", "audit_drain_install_incomplete", 1,
     "retire: a re-init that drops the queue has no replacing core queue to report it"),
    ("cpp/include/fasten.hpp", "audit_drain_dead_letter", 1,
     "the pump counts core's dead-letter events for dead_lettered()"),
    ("cpp/include/fasten.hpp", "audit_queue_events_dropped", 1,
     "stored_items_dropped_ reads core's event to count the stored rows it dropped"),
    ("cpp/include/fasten.hpp", "<unredactable>", 1,
     "warn_sink_failure_: stderr text when core's redacted error is not text"),
    ("rust/src/engine.rs", "audit_drain_lost_at_stop", 1,
     "queue_sys_line reads core's event to tell the caller a row is lost"),
    ("rust/src/engine.rs", "audit_drain_dead_letter", 1,
     "queue_sys_line reads core's event to tell the caller a row is lost"),
]


class SdkLogicInCore(unittest.TestCase):
    """SDK source holds no redaction, catalog or queue logic fasten-core
    implements, past LOGIC_ALLOWLIST."""

    def test_no_core_logic_in_sdk_source(self) -> None:
        self.assertEqual(allowlist_violations(codegen.logic_findings()), [],
                         "SDK source repeats fasten-core logic; move it to fasten-core "
                         "or allowlist it with the reason")

    def test_allowlist_has_no_duplicates(self) -> None:
        keys = [(f, lit) for f, lit, _, _ in LOGIC_ALLOWLIST]
        self.assertEqual(len(keys), len(set(keys)))

    def test_another_occurrence_in_an_allowlisted_file_fails(self) -> None:
        found = codegen.logic_findings()
        f, lit, _, _ = LOGIC_ALLOWLIST[0]
        self.assertNotEqual(allowlist_violations(found + [(f, 1, "planted", lit)]), [])

    def test_planted_core_logic_fails_the_check(self) -> None:
        tree = codegen.logic_findings()
        for path, text in [
            ("go/redact.go", 'var jwt = regexp.MustCompile(`eyJ[A-Za-z0-9_\\-]+`)\n'),
            ("python/fasten/redact.py", 'AWS = re.compile(r"ASIA[A-Z0-9]{16}")\n'),
            ("js/src/redact.js", 'const AWS = /AKIA[A-Z0-9]{16}/;\n'),
            ("rust/src/redact.rs", 'const PEM: &str = r"-----BEGIN (?:RSA |EC |)PRIVATE";\n'),
            ("swift/Sources/Fasten/Redact.swift", 'let r = "***JWT***"\n'),
            ("cpp/include/fasten.hpp", "inline bool luhn_ok(const std::string& d) { return true; }\n"),
            ("go/card.go", "func cardPrefix(d string) bool { return true }\n"),
            ("js/src/keys.js", 'const KEY = /api[_-]?key/i;\n'),
            ("python/fasten/auth.py", 'BEARER = re.compile(r"Bearer[ \\t]+(\\S{16,})")\n'),
            ("go/tokens.go", 'var gh = regexp.MustCompile(`(?:ghp|gho)_[A-Za-z0-9]{36}`)\n'),
            ("rust/src/keys.rs", 'const S: &str = r"sk_live_[A-Za-z0-9]{24,}";\n'),
            ("js/src/slack.js", 'const SLACK = /xox[abposr]-[A-Za-z0-9-]{10,}/;\n'),
            ("go/ring.go", 'v := os.Getenv("FASTEN_RING_MAX_BYTES")\n'),
            ("python/fasten/ring.py", 'v = os.environ.get("FASTEN_RING_MAX_BYTES")\n'),
            ("cpp/include/detail.hpp", 'auto v = std::getenv("FASTEN_MAX_DETAIL_BYTES");\n'),
            ("go/aws.go", 'var aws = regexp.MustCompile(`\\bAKIA[0-9A-Z]{16}\\b`)\n'),
            ("js/src/openai.js", 'const OPENAI = /\\bsk-[A-Za-z0-9_-]{32,}/;\n'),
            ("python/fasten/gh.py", 'GH = re.compile(r"\\bghp_[A-Za-z0-9]{36}")\n'),
            ("python/fasten/card.py", "def _luhn(d):\n    return True\n"),
            ("go/luhn.go", "func is_luhn_valid(d string) bool { return true }\n"),
            ("js/src/card.js", "function isLuhnValid(d) { return true; }\n"),
        ]:
            with self.subTest(path=path), tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                (root / path).parent.mkdir(parents=True)
                (root / path).write_text(text)
                planted = codegen.logic_findings(root)
                self.assertEqual([f for f, _, _, _ in planted], [path])
                self.assertEqual(len(allowlist_violations(tree + planted)), 1)


def allowlist_violations(found: list[tuple[str, int, str, str]]) -> list[str]:
    """Findings past LOGIC_ALLOWLIST, and entries that occur another number
    of times than they list."""
    allowed = {(f, lit): n for f, lit, n, _ in LOGIC_ALLOWLIST}
    seen = collections.Counter((f, lit) for f, _, _, lit in found)
    out = [f"{f}:{line}: {rule}: {lit!r}" for f, line, rule, lit in found if (f, lit) not in allowed]
    out += [f"{f}: {lit!r} occurs {seen[(f, lit)]} times, allowlisted {n}"
            for (f, lit), n in allowed.items() if seen[(f, lit)] != n]
    return out


class StripSource(unittest.TestCase):
    """What the logic rules see of a source file."""

    def rules(self, text: str, lang: str) -> list[str]:
        code = codegen.strip_source(text, lang)
        return [m.groupdict().get("lit") or m.group(0)
                for _, rx in codegen.LOGIC_RULES for m in rx.finditer(code)]

    def test_comments_do_not_count(self) -> None:
        for lang, text in [
            ("go", '// "audit_drain_failed"\n/* os.Getenv("FASTEN_REDACT_KEYS") */\nx := 1'),
            ("js", "// audit_queue_full\n/** forced to SHORT */\nconst x = 1;"),
            ("rs", "/// duplicate code\n/* /* nested */ _redact_failed */ let x = 1;"),
            ("swift", "/// `_truncated`\n/* /* a */ audit_drain_failed */ let x = 1"),
            ("hpp", "// env FASTEN_REDACT_KEYS\nint x = 1; /* audit_drain_failed */"),
        ]:
            with self.subTest(lang=lang):
                self.assertEqual(self.rules(text, lang), [])

    def test_python_comments_and_docstrings_do_not_count(self) -> None:
        text = 'def f():\n    """Emits audit_drain_failed."""\n    return 1  # forced to\n'
        self.assertEqual(self.rules(text, "py"), [])

    def test_strings_count(self) -> None:
        self.assertEqual(self.rules('x = "a // b"; y = "audit_drain_failed"', "go"),
                         ["audit_drain_failed"])
        self.assertEqual(self.rules("let s = r#\"_truncated\"#; let c = '\"';", "rs"),
                         ["_truncated"])
        self.assertEqual(self.rules('f(R"(duplicate code)");', "hpp"), ["duplicate code"])

    def test_env_reads_count(self) -> None:
        for lang, text in [
            ("py", 'v = os.environ.get("FASTEN_REDACT_KEYS")\n'),
            ("go", 'v, ok := os.LookupEnv("FASTEN_MAX_DETAIL_BYTES")'),
            ("js", "const v = process.env.FASTEN_REDACT_REPLACEMENT;"),
            ("swift", 'let v = ProcessInfo.processInfo.environment["FASTEN_REDACT_KEYS"]'),
            ("hpp", 'auto v = std::getenv("FASTEN_REDACT_NUMBERS");'),
            ("rs", 'let v = std::env::var("FASTEN_MAX_DETAIL_BYTES");'),
        ]:
            with self.subTest(lang=lang):
                self.assertEqual(len(self.rules(text, lang)), 1)

    def test_rust_test_modules_do_not_count(self) -> None:
        text = ('fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() { let _ = "}"; '
                'c("audit_drain_failed"); }\n}\nfn d() { e("audit_queue_full"); }\n')
        self.assertEqual(self.rules(text, "rs"), ["audit_queue_full"])

    def test_generated_blocks_do_not_count(self) -> None:
        text = (f"// {codegen.MARK_B} x\nconst A = \"duplicate code\";\n"
                f"// {codegen.MARK_E}\nconst B = 1;\n")
        self.assertEqual(self.rules(text, "js"), [])

    def test_envelope_copy(self) -> None:
        sys_list = '["timestamp", "level", "event", "service_id", "node_id", "request_id", "logger"]'
        self.assertEqual(len(self.rules(f"x = {sys_list}\n", "py")), 1)
        self.assertTrue(codegen._envelope_copy(sys_list))
        self.assertFalse(codegen._envelope_copy('"request_id", "timestamp", "level", "service_id"'))
        self.assertFalse(codegen._envelope_copy('"timestamp", "level", "logger"'))

    def test_retention_default(self) -> None:
        for lang, text, hits in [
            ("py", "    retention_class: RetentionClass = RetentionClass.MEDIUM\n", 1),
            ("py", 'c = m.get("retention_class", "medium")\n', 1),
            ("js", 'const c = opts.retentionClass ?? "long";', 1),
            ("py", "Meta(retention_class=RetentionClass.LONG)\n", 0),
            ("rs", "let m = Meta { retention_class: RetentionClass::Long };", 0),
        ]:
            with self.subTest(text=text):
                got = [r for r in self.rules(text, lang) if "etention" in r]
                self.assertEqual(len(got), hits)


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

    def test_syslog_has_no_api_columns(self) -> None:
        out = codegen.gen_store_schema({})
        syslog = out[out.index("SYSLOG_COLUMNS"):]
        self.assertIn('name: "event"', syslog)
        for col in ("method", "path", "status"):
            self.assertNotIn(f'name: "{col}"', syslog)
            self.assertIn(f'name: "{col}"', out[out.index("API_COLUMNS"):out.index("SYSLOG_COLUMNS")])

    def test_an_unknown_type_is_refused(self) -> None:
        with self.assertRaises(KeyError):
            codegen._store_column({"name": "x", "type": "uuid", "null": True})



class RowAndMeta(unittest.TestCase):
    GENERATORS = [codegen.gen_go_row, codegen.gen_go_meta, codegen.gen_go_core_meta,
                  codegen.gen_rust_row, codegen.gen_rust_meta,
                  codegen.gen_cpp_row, codegen.gen_cpp_meta,
                  codegen.gen_python_row, codegen.gen_python_meta,
                  codegen.gen_ts_row, codegen.gen_ts_meta,
                  codegen.gen_swift_row, codegen.gen_swift_coding_keys,
                  codegen.gen_swift_meta, codegen.gen_java_row, codegen.gen_java_meta]

    def setUp(self) -> None:
        self.spec = codegen.load_spec()

    def test_wire_only_fields_are_left_out(self) -> None:
        names = [n for n, _ in codegen.row_fields(self.spec)]
        self.assertNotIn("shape", names)
        self.assertEqual(names[0], "wire_version")
        self.assertNotIn("shape", codegen.gen_go_row(self.spec))

    def test_a_spec_field_without_a_type_fails(self) -> None:
        spec = codegen.load_spec()
        spec["properties"]["new_field"] = {"type": "string"}
        spec["$defs"]["Meta"]["properties"]["new_flag"] = {"type": "boolean"}
        for gen in self.GENERATORS:
            with self.subTest(gen=gen.__name__), self.assertRaises(ValueError) as cm:
                gen(spec)
            self.assertRegex(str(cm.exception), "new_field|new_flag")

    def test_a_type_for_a_field_the_spec_lacks_fails(self) -> None:
        spec = codegen.load_spec()
        del spec["properties"]["detail_salt"]
        del spec["$defs"]["Meta"]["properties"]["high_volume"]
        for gen in self.GENERATORS:
            with self.subTest(gen=gen.__name__), self.assertRaises(ValueError) as cm:
                gen(spec)
            self.assertRegex(str(cm.exception), "detail_salt|high_volume")

    def test_go_core_meta_has_meta_fields_in_order(self) -> None:
        # Go converts between the two types, which needs the same order.
        meta = [ln.split()[0] for ln in codegen.gen_go_meta(self.spec).splitlines()
                if not ln.strip().startswith("//")]
        core = [ln.split()[0] for ln in codegen.gen_go_core_meta(self.spec).splitlines()]
        self.assertEqual(meta, core)

    def test_cpp_defaults_come_from_the_spec(self) -> None:
        row = codegen.gen_cpp_row(self.spec)
        self.assertIn('std::string wire_version = "1";', row)
        self.assertIn('std::string actor = "system";', row)
        self.assertIn('std::string severity = "info";', row)
        self.assertIn("bool pii_in_detail = false;", row)
        self.assertIn("std::string tenant_id;", row)

    def test_python_lists_fields_without_a_default_first(self) -> None:
        fields = [ln.split(":")[0].strip() for ln in codegen.gen_python_row(self.spec).splitlines()
                  if not ln.strip().startswith("#")]
        required = [n for n in fields if codegen.PY_ROW[n][1] is None]
        self.assertEqual(fields[:len(required)], required)
        self.assertEqual(required[0], "id")
        self.assertEqual(fields[len(required)], "tenant_id")

    def test_swift_coding_keys_name_every_row_field(self) -> None:
        keys = codegen.gen_swift_coding_keys(self.spec)
        self.assertIn('case originID = "origin_id"', keys)
        self.assertIn("        case hash", keys.splitlines())
        self.assertEqual(len(keys.splitlines()), len(codegen.row_fields(self.spec)))

    def test_swift_enums_follow_the_spec(self) -> None:
        enums = codegen.gen_swift_enums(self.spec)
        self.assertIn("case critical", enums)
        self.assertIn('case agentTool = "agent_tool"', enums)
        self.assertIn('case short_ = "short"', enums)
        self.assertNotIn("case system", enums)

    def test_java_components_end_without_a_comma(self) -> None:
        last = codegen.gen_java_row(self.spec).splitlines()[-1]
        self.assertEqual(last.strip(), "Optional<String> detailCommitment")

    # The field order each SDK had before its fields were generated. C++
    # brace-initialisation, Java records and Python dataclasses take fields by
    # position, and Rust and Go serialise a row in field order, so the order
    # must not change with the spec's. Java keeps its components' places and
    # adds the ones it lacked after them.
    ROW_HEAD = ["wire_version", "id", "origin_id", "monotonic_seq", "timestamp",
                "code", "action", "severity", "service_id", "source_node_id",
                "tenant_id", "actor", "actor_kind", "target", "category", "domain",
                "method", "request_id", "detail", "pii_in_detail"]
    ROW_GO_CPP = ROW_HEAD + ["shipped_at", "canonical_form_id", "prev_hash", "hash",
                             "detail_salt", "detail_commitment"]
    ROW_RUST = ROW_HEAD + ["prev_hash", "hash", "canonical_form_id", "detail_salt",
                           "detail_commitment", "shipped_at"]
    META = ["id", "domain", "category", "action", "severity", "description", "emitter",
            "retention_class", "high_volume", "pii_in_detail", "detail_passthrough_keys",
            "declared_unused"]
    META_DECLARED_FIRST = META[:-2] + ["declared_unused", "detail_passthrough_keys"]
    ROW_PYTHON = ROW_HEAD[1:-1] + ["wire_version", "shipped_at", "canonical_form_id",
                                   "prev_hash", "hash", "detail_salt",
                                   "detail_commitment", "pii_in_detail"]
    META_PYTHON = META_DECLARED_FIRST[1:7] + ["id"] + META_DECLARED_FIRST[7:]
    ROW_SWIFT = ROW_HEAD[:-1] + ["shipped_at", "prev_hash", "hash", "canonical_form_id",
                                 "detail_salt", "detail_commitment", "pii_in_detail"]
    ROW_JAVA = ROW_HEAD[1:] + ["shipped_at", "wire_version", "prev_hash", "hash",
                               "canonical_form_id", "detail_salt", "detail_commitment"]

    @staticmethod
    def _names(generated: str, pattern: str) -> list[str]:
        return [m.group(1) for m in re.finditer(pattern, generated, re.M)]

    def test_field_order_is_pinned(self) -> None:
        go = r"^\t(\w+) "
        rust = r"^    pub (\w+):"
        cpp = r"^    \S+ (\w+)(?: = .*)?;$"
        python = r"^    (\w+): "
        ts = r"^\t(\w+)\??: "
        swift = r"^    public (?:let|internal\(set\) var) (\w+):"
        java = r"^ {12}[\w<>, ]+ (\w+),?$"
        sw, ja = codegen.swift_name, codegen.camel
        cases = [
            (codegen.gen_go_row, go, [codegen.go_field(n) for n in self.ROW_GO_CPP]),
            (codegen.gen_go_meta, go, [codegen.go_field(n) for n in self.META]),
            (codegen.gen_go_core_meta, go, [codegen.go_field(n) for n in self.META]),
            (codegen.gen_rust_row, rust, self.ROW_RUST),
            (codegen.gen_rust_meta, rust, self.META),
            (codegen.gen_cpp_row, cpp, self.ROW_GO_CPP),
            (codegen.gen_cpp_meta, cpp, self.META),
            (codegen.gen_python_row, python, self.ROW_PYTHON),
            (codegen.gen_python_meta, python, self.META_PYTHON),
            (codegen.gen_ts_row, ts, self.ROW_GO_CPP),
            (codegen.gen_ts_meta, ts, [codegen.camel(n) for n in self.META]),
            (codegen.gen_swift_row, swift, [sw(n) for n in self.ROW_SWIFT]),
            (codegen.gen_swift_coding_keys, r"^        case (\w+)", [sw(n) for n in self.ROW_SWIFT]),
            (codegen.gen_swift_meta, swift, [sw(n) for n in self.META_DECLARED_FIRST]),
            (codegen.gen_java_row, java, [ja(n) for n in self.ROW_JAVA]),
            (codegen.gen_java_meta, java, [ja(n) for n in self.META_DECLARED_FIRST]),
        ]
        for gen, pattern, want in cases:
            with self.subTest(gen=gen.__name__):
                self.assertEqual(self._names(gen(self.spec), pattern), want)

    def test_spec_order_does_not_move_fields(self) -> None:
        spec = codegen.load_spec()
        spec["properties"] = dict(reversed(list(spec["properties"].items())))
        meta = spec["$defs"]["Meta"]
        meta["properties"] = dict(reversed(list(meta["properties"].items())))
        self.assertEqual(codegen.gen_cpp_meta(spec), codegen.gen_cpp_meta(self.spec))
        self.assertEqual(codegen.gen_rust_row(spec), codegen.gen_rust_row(self.spec))
        self.assertEqual(codegen.gen_go_row(spec), codegen.gen_go_row(self.spec))
        self.assertEqual(codegen.gen_java_row(spec), codegen.gen_java_row(self.spec))
        self.assertEqual(codegen.gen_python_meta(spec), codegen.gen_python_meta(self.spec))

    def test_a_description_ending_in_a_backslash_fails(self) -> None:
        for gen in (codegen.gen_cpp_row, codegen.gen_rust_row, codegen.gen_go_row,
                    codegen.gen_python_row, codegen.gen_ts_row, codegen.gen_swift_row,
                    codegen.gen_java_row):
            key = "target"
            spec = codegen.load_spec()
            spec["properties"][key]["description"] = "a path like C:\\"
            with self.subTest(gen=gen.__name__), self.assertRaises(ValueError) as cm:
                gen(spec)
            self.assertIn("backslash", str(cm.exception))
            self.assertIn(key, str(cm.exception))

    def test_a_description_with_a_newline_fails(self) -> None:
        for gen in (codegen.gen_cpp_meta, codegen.gen_rust_meta, codegen.gen_go_meta,
                    codegen.gen_python_meta, codegen.gen_ts_meta, codegen.gen_swift_meta,
                    codegen.gen_java_meta):
            spec = codegen.load_spec()
            spec["$defs"]["Meta"]["properties"]["emitter"]["description"] = "one\ntwo"
            with self.subTest(gen=gen.__name__), self.assertRaises(ValueError) as cm:
                gen(spec)
            self.assertIn("newline", str(cm.exception))

    def test_a_description_that_would_break_a_doc_comment_fails(self) -> None:
        for text, needle in (("logs/*/app", "*/"), ("C:\\users\\audit", "\\u")):
            for gen in (codegen.gen_ts_row, codegen.gen_java_row):
                spec = codegen.load_spec()
                spec["properties"]["target"]["description"] = text
                with self.subTest(gen=gen.__name__, text=text), \
                        self.assertRaises(ValueError) as cm:
                    gen(spec)
                self.assertIn(needle, str(cm.exception))
                self.assertIn("target", str(cm.exception))

    def test_an_enum_value_doc_ending_in_a_backslash_fails(self) -> None:
        spec = codegen.load_spec()
        spec["properties"]["method"]["x-values"]["cli"] = "typed at a prompt \\"
        with self.assertRaises(ValueError) as cm:
            codegen.gen_cpp(spec)
        self.assertIn("x-values.cli", str(cm.exception))

    def test_a_backslash_inside_a_description_is_kept(self) -> None:
        spec = codegen.load_spec()
        spec["properties"]["target"]["description"] = "a\\b path"
        self.assertIn("// a\\b path", codegen.gen_cpp_row(spec))

    def test_named_blocks_do_not_find_each_other(self) -> None:
        enums, row, meta = (codegen.Adapter("x", pathlib.Path("f"), "//", str, block=b)
                            for b in ("", "Row", "Meta"))
        for a in (enums, row, meta):
            for b in (enums, row, meta):
                found = a.find_begin() in b.marker_begin() or a.find_end() in b.marker_end()
                self.assertEqual(found, a is b, (a.block, b.block))


if __name__ == "__main__":
    unittest.main()
