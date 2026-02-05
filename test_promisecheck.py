#!/usr/bin/env python3
"""Tests for promisecheck — Does Your Code Keep Its Promises?"""

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest


TOOL = os.path.join(os.path.dirname(__file__), "promisecheck.py")


def run_tool(*args: str, input_text: str = "") -> subprocess.CompletedProcess:
    """Run promisecheck as subprocess."""
    return subprocess.run(
        [sys.executable, TOOL, *args],
        capture_output=True, text=True, input=input_text,
    )


def analyze_code(code: str, filename: str = "test.py") -> dict:
    """Write code to temp file, analyze, return JSON results."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", delete=False, dir=tempfile.gettempdir()
    ) as f:
        f.write(textwrap.dedent(code))
        f.flush()
        try:
            result = run_tool("--json", f.name)
            return json.loads(result.stdout)
        finally:
            os.unlink(f.name)


def get_rules(results: dict) -> list[str]:
    """Extract rule IDs from results."""
    return [f["rule"] for f in results.get("findings", [])]


def get_findings_for_rule(results: dict, rule: str) -> list[dict]:
    """Get findings for a specific rule."""
    return [f for f in results.get("findings", []) if f["rule"] == rule]


class TestPM01ValidationNeverRejects(unittest.TestCase):
    """PM01: Validation function that never rejects."""

    def test_validate_always_true(self):
        results = analyze_code("""
            def validate_email(email):
                return True
        """)
        self.assertIn("PM01", get_rules(results))

    def test_validate_with_raise(self):
        results = analyze_code("""
            def validate_email(email):
                if "@" not in email:
                    raise ValueError("Invalid email")
                return True
        """)
        self.assertNotIn("PM01", get_rules(results))

    def test_validate_returns_false(self):
        results = analyze_code("""
            def validate_email(email):
                if "@" not in email:
                    return False
                return True
        """)
        self.assertNotIn("PM01", get_rules(results))

    def test_is_valid_always_true(self):
        results = analyze_code("""
            def is_valid(data):
                return True
        """)
        self.assertIn("PM01", get_rules(results))

    def test_verify_with_check(self):
        results = analyze_code("""
            def verify_token(token):
                if not check(token):
                    return None
                return True
        """)
        self.assertNotIn("PM01", get_rules(results))

    def test_empty_validate_skipped(self):
        """Empty validation body detected by PM09, not PM01."""
        results = analyze_code("""
            def validate_email(email):
                pass
        """)
        # PM09 should fire, not PM01
        self.assertNotIn("PM01", get_rules(results))


class TestPM02FilterNoLogic(unittest.TestCase):
    """PM02: Filter function with no filtering logic."""

    def test_filter_returns_input(self):
        results = analyze_code("""
            def filter_items(items):
                return items
        """)
        self.assertIn("PM02", get_rules(results))

    def test_filter_with_comprehension(self):
        results = analyze_code("""
            def filter_items(items):
                return [x for x in items if x > 0]
        """)
        self.assertNotIn("PM02", get_rules(results))

    def test_filter_with_if(self):
        results = analyze_code("""
            def filter_items(items):
                result = []
                for item in items:
                    if item.active:
                        result.append(item)
                return result
        """)
        self.assertNotIn("PM02", get_rules(results))

    def test_exclude_no_logic(self):
        results = analyze_code("""
            def exclude_deleted(records):
                return records
        """)
        self.assertIn("PM02", get_rules(results))


class TestPM03UnusedParameters(unittest.TestCase):
    """PM03: Function doesn't use its parameters."""

    def test_unused_param(self):
        results = analyze_code("""
            def process(data, config):
                return data.run()
        """)
        findings = get_findings_for_rule(results, "PM03")
        self.assertTrue(any("config" in f["title"] for f in findings))

    def test_all_params_used(self):
        results = analyze_code("""
            def add(a, b):
                return a + b
        """)
        self.assertNotIn("PM03", get_rules(results))

    def test_underscore_param_ok(self):
        results = analyze_code("""
            def handler(event, _context):
                return process(event)
        """)
        self.assertNotIn("PM03", get_rules(results))

    def test_self_and_cls_excluded(self):
        results = analyze_code("""
            class Foo:
                def method(self, x):
                    return x
        """)
        # Should not complain about 'self'
        findings = get_findings_for_rule(results, "PM03")
        self.assertFalse(any("self" in f["title"] for f in findings))


class TestPM04ConstantReturn(unittest.TestCase):
    """PM04: Function always returns the same constant."""

    def test_always_returns_true(self):
        results = analyze_code("""
            def check_perms(user, resource):
                return True
        """)
        self.assertIn("PM04", get_rules(results))

    def test_always_returns_42(self):
        results = analyze_code("""
            def calculate(x, y):
                return 42
        """)
        self.assertIn("PM04", get_rules(results))

    def test_variable_return(self):
        results = analyze_code("""
            def calculate(x, y):
                return x + y
        """)
        self.assertNotIn("PM04", get_rules(results))

    def test_no_params_constant_ok(self):
        """Constants are fine if function takes no params."""
        results = analyze_code("""
            def get_version():
                return "1.0.0"
        """)
        self.assertNotIn("PM04", get_rules(results))


class TestPM05IONoIO(unittest.TestCase):
    """PM05: I/O function has no I/O operations."""

    def test_save_no_io(self):
        results = analyze_code("""
            def save_data(data):
                result = data.copy()
                return result
        """)
        self.assertIn("PM05", get_rules(results))

    def test_save_with_open(self):
        results = analyze_code("""
            def save_data(data, path):
                with open(path, 'w') as f:
                    f.write(str(data))
        """)
        self.assertNotIn("PM05", get_rules(results))

    def test_load_with_io(self):
        results = analyze_code("""
            def load_config(path):
                with open(path) as f:
                    return json.load(f)
        """)
        self.assertNotIn("PM05", get_rules(results))

    def test_read_no_io(self):
        results = analyze_code("""
            def read_data(source):
                return source
        """)
        self.assertIn("PM05", get_rules(results))


class TestPM06ParseNoProcessing(unittest.TestCase):
    """PM06: Parse function has no string processing."""

    def test_parse_returns_input(self):
        results = analyze_code("""
            def parse(data):
                return data
        """)
        self.assertIn("PM06", get_rules(results))

    def test_parse_with_split(self):
        results = analyze_code("""
            def parse(data):
                parts = data.split(",")
                return parts
        """)
        self.assertNotIn("PM06", get_rules(results))

    def test_extract_with_regex(self):
        results = analyze_code("""
            def extract_emails(text):
                import re
                return re.findall(r'[\\w.]+@[\\w.]+', text)
        """)
        self.assertNotIn("PM06", get_rules(results))


class TestPM07SortNoSort(unittest.TestCase):
    """PM07: Sort function has no sorting logic."""

    def test_sort_returns_input(self):
        results = analyze_code("""
            def sort_items(items):
                return items
        """)
        self.assertIn("PM07", get_rules(results))

    def test_sort_with_sorted(self):
        results = analyze_code("""
            def sort_items(items):
                return sorted(items)
        """)
        self.assertNotIn("PM07", get_rules(results))

    def test_sort_with_method(self):
        results = analyze_code("""
            def sort_items(items):
                items.sort()
                return items
        """)
        self.assertNotIn("PM07", get_rules(results))


class TestPM08ReturnAnnotationNone(unittest.TestCase):
    """PM08: Return annotation but returns None."""

    def test_annotated_returns_none(self):
        results = analyze_code("""
            def get_user(user_id: int) -> dict:
                return
        """)
        self.assertIn("PM08", get_rules(results))

    def test_annotated_returns_value(self):
        results = analyze_code("""
            def get_user(user_id: int) -> dict:
                return {"id": user_id}
        """)
        self.assertNotIn("PM08", get_rules(results))

    def test_optional_none_ok(self):
        """If annotation includes None, returning None is fine."""
        results = analyze_code("""
            from typing import Optional
            def get_user(user_id: int) -> None:
                return
        """)
        self.assertNotIn("PM08", get_rules(results))


class TestPM09EmptyBody(unittest.TestCase):
    """PM09: Empty function body without @abstractmethod."""

    def test_pass_body(self):
        results = analyze_code("""
            def process(data):
                pass
        """)
        self.assertIn("PM09", get_rules(results))

    def test_ellipsis_body(self):
        results = analyze_code("""
            def process(data):
                ...
        """)
        self.assertIn("PM09", get_rules(results))

    def test_abstract_method_ok(self):
        results = analyze_code("""
            from abc import abstractmethod
            class Base:
                @abstractmethod
                def process(self, data):
                    pass
        """)
        self.assertNotIn("PM09", get_rules(results))

    def test_docstring_only(self):
        results = analyze_code("""
            def process(data):
                \"\"\"Process data.\"\"\"
        """)
        self.assertIn("PM09", get_rules(results))

    def test_private_method_skipped(self):
        results = analyze_code("""
            def _helper():
                pass
        """)
        self.assertNotIn("PM09", get_rules(results))


class TestPM10ExceptionSwallow(unittest.TestCase):
    """PM10: Exception silently swallowed."""

    def test_bare_except_pass(self):
        results = analyze_code("""
            def process(data):
                try:
                    return int(data)
                except:
                    pass
        """)
        self.assertIn("PM10", get_rules(results))

    def test_except_exception_return_none(self):
        results = analyze_code("""
            def process(data):
                try:
                    return int(data)
                except Exception:
                    return None
        """)
        self.assertIn("PM10", get_rules(results))

    def test_except_with_logging(self):
        results = analyze_code("""
            def process(data):
                try:
                    return int(data)
                except Exception as e:
                    logger.error(f"Failed: {e}")
                    raise
        """)
        self.assertNotIn("PM10", get_rules(results))

    def test_specific_exception_ok(self):
        results = analyze_code("""
            def process(data):
                try:
                    return int(data)
                except ValueError:
                    return None
        """)
        self.assertNotIn("PM10", get_rules(results))


class TestPM11AuthNoChecks(unittest.TestCase):
    """PM11: Auth function with no credential checking."""

    def test_auth_always_passes(self):
        results = analyze_code("""
            def authenticate(username, password):
                return True
        """)
        self.assertIn("PM11", get_rules(results))

    def test_auth_with_check(self):
        results = analyze_code("""
            def authenticate(username, password):
                if password != get_stored_hash(username):
                    return False
                return True
        """)
        self.assertNotIn("PM11", get_rules(results))

    def test_authorize_no_logic(self):
        results = analyze_code("""
            def authorize(user, resource):
                return True
        """)
        self.assertIn("PM11", get_rules(results))


class TestPM12SearchNoLogic(unittest.TestCase):
    """PM12: Search function has no search logic."""

    def test_search_returns_input(self):
        results = analyze_code("""
            def search(query):
                return query
        """)
        self.assertIn("PM12", get_rules(results))

    def test_search_with_loop(self):
        results = analyze_code("""
            def search(items, query):
                for item in items:
                    if query in item:
                        return item
                return None
        """)
        self.assertNotIn("PM12", get_rules(results))

    def test_find_with_method(self):
        results = analyze_code("""
            def find_user(db, user_id):
                return db.get(user_id)
        """)
        self.assertNotIn("PM12", get_rules(results))


class TestPM13UnusedLocals(unittest.TestCase):
    """PM13: Unused local variables suggesting missing logic."""

    def test_multiple_unused(self):
        results = analyze_code("""
            def process(data):
                result = transform(data)
                error_count = 0
                warning_count = 0
                return data
        """)
        self.assertIn("PM13", get_rules(results))

    def test_all_used(self):
        results = analyze_code("""
            def process(data):
                result = transform(data)
                return result
        """)
        self.assertNotIn("PM13", get_rules(results))


class TestCLI(unittest.TestCase):
    """Test CLI interface."""

    def test_help(self):
        result = run_tool("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("promisecheck", result.stdout)

    def test_version(self):
        result = run_tool("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("0.1.0", result.stdout)

    def test_json_output(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("def validate(x): return True\n")
            f.flush()
            try:
                result = run_tool("--json", f.name)
                data = json.loads(result.stdout)
                self.assertIn("findings", data)
                self.assertIn("grade", data)
            finally:
                os.unlink(f.name)

    def test_no_files(self):
        result = run_tool("/nonexistent/path")
        self.assertEqual(result.returncode, 1)

    def test_ci_mode_pass(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("def add(a, b): return a + b\n")
            f.flush()
            try:
                result = run_tool("--ci", "--threshold", "C", f.name)
                self.assertEqual(result.returncode, 0)
            finally:
                os.unlink(f.name)

    def test_ci_mode_fail(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(textwrap.dedent("""
                def validate_email(email): return True
                def authenticate(u, p): return True
                def save_data(d): return d
                def filter_items(items): return items
                def parse(data): return data
            """))
            f.flush()
            try:
                result = run_tool("--ci", "--threshold", "A", f.name)
                self.assertEqual(result.returncode, 1)
            finally:
                os.unlink(f.name)

    def test_ignore_rules(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("def validate(x): return True\n")
            f.flush()
            try:
                result = run_tool("--json", "--ignore-rules", "PM01,PM04", f.name)
                data = json.loads(result.stdout)
                rules = [f["rule"] for f in data["findings"]]
                self.assertNotIn("PM01", rules)
                self.assertNotIn("PM04", rules)
            finally:
                os.unlink(f.name)

    def test_min_severity(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(textwrap.dedent("""
                def validate(x): return True
                def process(data):
                    result = 1
                    error = 2
                    warning = 3
                    return data
            """))
            f.flush()
            try:
                result = run_tool("--json", "--min-severity", "high", f.name)
                data = json.loads(result.stdout)
                for finding in data["findings"]:
                    self.assertIn(finding["severity"], ["critical", "high"])
            finally:
                os.unlink(f.name)


class TestCleanCode(unittest.TestCase):
    """Well-written code should get a clean bill of health."""

    def test_clean_module(self):
        results = analyze_code("""
            def add(a, b):
                return a + b

            def validate_email(email):
                if "@" not in email:
                    raise ValueError("Invalid email")
                parts = email.split("@")
                if len(parts) != 2:
                    raise ValueError("Invalid email format")
                return True

            def filter_active(users):
                return [u for u in users if u.active]

            def save_report(data, path):
                with open(path, 'w') as f:
                    f.write(str(data))
        """)
        self.assertEqual(results["grade"], "A")
        self.assertEqual(results["total_findings"], 0)


class TestEdgeCases(unittest.TestCase):
    """Edge cases and false positive prevention."""

    def test_dunder_methods_skipped(self):
        results = analyze_code("""
            class Foo:
                def __init__(self):
                    pass
                def __repr__(self):
                    return "Foo()"
        """)
        self.assertNotIn("PM09", get_rules(results))

    def test_overload_skipped(self):
        results = analyze_code("""
            from typing import overload
            @overload
            def process(x: int) -> int: ...
            @overload
            def process(x: str) -> str: ...
        """)
        self.assertNotIn("PM09", get_rules(results))

    def test_test_functions_skipped_pm09(self):
        results = analyze_code("""
            def test_placeholder():
                pass
        """)
        self.assertNotIn("PM09", get_rules(results))

    def test_async_functions(self):
        results = analyze_code("""
            async def validate_token(token):
                return True
        """)
        self.assertIn("PM01", get_rules(results))

    def test_syntax_error_handled(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("def broken(:\n")
            f.flush()
            try:
                result = run_tool("--json", f.name)
                data = json.loads(result.stdout)
                self.assertIn("PM00", get_rules(data))
            finally:
                os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
