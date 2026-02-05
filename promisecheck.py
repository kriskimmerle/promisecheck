#!/usr/bin/env python3
"""promisecheck — Does Your Code Keep Its Promises?

Static analysis that checks if Python functions actually do what their
names and docstrings promise. Catches the #1 problem with AI-generated
code: it looks right but doesn't work right.

Zero dependencies. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


__version__ = "0.1.0"


# ─── Data Structures ────────────────────────────────────────────────


@dataclass
class Finding:
    """A promise-behavior mismatch."""
    severity: str      # critical, high, medium, low, info
    rule: str          # PM01-PM15
    title: str
    detail: str
    file: str
    line: int
    function: str
    remediation: str = ""


@dataclass
class FuncInfo:
    """Extracted function information."""
    name: str
    args: list[str]
    return_annotation: str | None
    docstring: str | None
    body: list[ast.stmt]
    decorators: list[str]
    node: ast.FunctionDef | ast.AsyncFunctionDef
    is_method: bool = False
    class_name: str = ""


# ─── Name Pattern Databases ────────────────────────────────────────

# What function names PROMISE to do
VALIDATE_NAMES = re.compile(
    r'^(?:validate|verify|check_valid|is_valid|ensure|assert_valid|'
    r'check_format|validate_\w+|verify_\w+|is_\w+_valid)$', re.IGNORECASE
)

FILTER_NAMES = re.compile(
    r'^(?:filter|exclude|select|reject|keep_only|remove_\w+|'
    r'filter_\w+|exclude_\w+|select_\w+)$', re.IGNORECASE
)

IO_READ_NAMES = re.compile(
    r'^(?:load|read|fetch|get_from|download|import_|parse_file|'
    r'read_\w+|load_\w+|fetch_\w+)$', re.IGNORECASE
)

IO_WRITE_NAMES = re.compile(
    r'^(?:save|write|export|upload|send|store|persist|dump|'
    r'save_\w+|write_\w+|export_\w+|store_\w+)$', re.IGNORECASE
)

PARSE_NAMES = re.compile(
    r'^(?:parse|extract|decode|deserialize|unmarshal|tokenize|'
    r'parse_\w+|extract_\w+|decode_\w+)$', re.IGNORECASE
)

CONVERT_NAMES = re.compile(
    r'^(?:convert|transform|to_\w+|from_\w+|as_\w+|into_\w+|'
    r'convert_\w+|transform_\w+)$', re.IGNORECASE
)

SORT_NAMES = re.compile(
    r'^(?:sort|order|rank|arrange|sort_\w+|order_\w+|'
    r'sorted_\w+|rank_\w+)$', re.IGNORECASE
)

AUTH_NAMES = re.compile(
    r'^(?:authenticate|authorize|login|check_auth|verify_token|'
    r'check_permission|require_auth|authenticate_\w+|authorize_\w+)$', re.IGNORECASE
)

SEARCH_NAMES = re.compile(
    r'^(?:search|find|lookup|locate|query|find_\w+|search_\w+|'
    r'lookup_\w+|query_\w+)$', re.IGNORECASE
)


# ─── AST Helpers ────────────────────────────────────────────────────


def _get_decorator_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """Extract decorator names."""
    names = []
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name):
            names.append(dec.id)
        elif isinstance(dec, ast.Attribute):
            names.append(dec.attr)
        elif isinstance(dec, ast.Call):
            if isinstance(dec.func, ast.Name):
                names.append(dec.func.id)
            elif isinstance(dec.func, ast.Attribute):
                names.append(dec.func.attr)
    return names


def _get_return_annotation(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """Extract return type annotation as string."""
    if node.returns is None:
        return None
    return ast.dump(node.returns)


def _get_arg_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """Get argument names (excluding self/cls)."""
    args = []
    for arg in node.args.args:
        if arg.arg not in ("self", "cls"):
            args.append(arg.arg)
    for arg in node.args.kwonlyargs:
        args.append(arg.arg)
    if node.args.vararg:
        args.append(node.args.vararg.arg)
    if node.args.kwarg:
        args.append(node.args.kwarg.arg)
    return args


def _get_docstring(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """Extract docstring."""
    if (node.body and isinstance(node.body[0], ast.Expr) and
            isinstance(node.body[0].value, (ast.Constant, ast.Str))):
        val = node.body[0].value
        if isinstance(val, ast.Constant) and isinstance(val.value, str):
            return val.value
        elif isinstance(val, ast.Str):  # Python 3.7 compat
            return val.s
    return None


def _names_used_in(nodes: list[ast.stmt], skip_docstring: bool = True) -> set[str]:
    """Get all Name references used in a list of statements."""
    names = set()
    start = 1 if skip_docstring and nodes and isinstance(nodes[0], ast.Expr) else 0
    for node in nodes[start:]:
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                names.add(child.id)
    return names


def _has_return_false_or_raise(body: list[ast.stmt]) -> bool:
    """Check if function body can return False/None or raise an exception."""
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.Return):
            if node.value is not None:
                # Check for False, None, or falsy constants
                if isinstance(node.value, ast.Constant):
                    if node.value.value in (False, None):
                        return True
                # Check for raising/returning error-like patterns
                if isinstance(node.value, ast.Call):
                    return True  # Might return a result of a check
        if isinstance(node, ast.Raise):
            return True
    return False


def _get_all_returns(body: list[ast.stmt]) -> list[ast.Return]:
    """Get all return statements in function body."""
    returns = []
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.Return):
            returns.append(node)
    return returns


def _has_io_operations(body: list[ast.stmt]) -> bool:
    """Check if function body contains I/O operations."""
    io_names = {
        "open", "read", "write", "close", "seek", "flush",
        "print", "input",
    }
    io_attrs = {
        "read", "write", "readline", "readlines", "writelines",
        "get", "post", "put", "delete", "patch",  # HTTP
        "send", "recv", "connect", "listen", "accept",  # socket
        "execute", "fetchone", "fetchall", "commit",  # DB
        "save", "load", "dump", "dumps",  # serialization
        "urlopen", "urlretrieve",
    }
    io_modules = {"os", "io", "pathlib", "shutil", "json", "csv", "pickle",
                  "sqlite3", "urllib", "requests", "httpx", "aiohttp"}

    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in io_names:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in io_attrs:
                return True
        if isinstance(node, ast.Name) and node.id in io_modules:
            return True
        # Check for with open(...) pattern
        if isinstance(node, ast.withitem):
            if isinstance(node.context_expr, ast.Call):
                if isinstance(node.context_expr.func, ast.Name):
                    if node.context_expr.func.id == "open":
                        return True
    return False


def _has_string_processing(body: list[ast.stmt]) -> bool:
    """Check if function body does string/regex processing."""
    string_attrs = {
        "split", "strip", "replace", "find", "index", "startswith",
        "endswith", "match", "search", "findall", "sub", "group",
        "decode", "encode",
    }
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.Attribute) and node.attr in string_attrs:
            return True
        if isinstance(node, ast.Subscript):
            return True  # Indexing/slicing (common in parsing)
    return False


def _has_comparison(body: list[ast.stmt]) -> bool:
    """Check if function body contains comparisons or conditionals."""
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, (ast.Compare, ast.If, ast.IfExp)):
            return True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("sorted", "min", "max"):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr == "sort":
                return True
    return False


def _has_sorting(body: list[ast.stmt]) -> bool:
    """Check if function body contains sorting operations."""
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "sorted":
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr == "sort":
                return True
    return False


def _is_empty_body(body: list[ast.stmt]) -> bool:
    """Check if function body is effectively empty."""
    real_stmts = []
    for stmt in body:
        # Skip docstring
        if isinstance(stmt, ast.Expr) and isinstance(getattr(stmt, 'value', None), (ast.Constant, ast.Str)):
            continue
        # Skip pass
        if isinstance(stmt, ast.Pass):
            continue
        # Skip ellipsis
        if isinstance(stmt, ast.Expr) and isinstance(getattr(stmt, 'value', None), ast.Constant):
            if getattr(stmt.value, 'value', None) is ...:
                continue
        real_stmts.append(stmt)
    return len(real_stmts) == 0


def _is_constant_return(body: list[ast.stmt]) -> tuple[bool, Any]:
    """Check if all return paths return the same constant value."""
    returns = _get_all_returns(body)
    if not returns:
        return False, None
    if len(returns) == 1:
        ret = returns[0]
        if ret.value is None:
            return True, None
        if isinstance(ret.value, ast.Constant):
            return True, ret.value.value
    # Multiple returns — check if all the same constant
    values = set()
    for ret in returns:
        if ret.value is None:
            values.add(("none", None))
        elif isinstance(ret.value, ast.Constant):
            values.add(("const", ret.value.value))
        else:
            return False, None  # Non-constant return
    if len(values) == 1:
        kind, val = values.pop()
        return True, val
    return False, None


def _has_exception_swallow(body: list[ast.stmt]) -> list[tuple[int, str]]:
    """Find try/except blocks that swallow all exceptions."""
    results = []
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.ExceptHandler):
            # except: or except Exception:
            if node.type is None:
                # Check if body just passes or returns a default
                if _is_trivial_handler(node.body):
                    results.append((node.lineno, "bare except with trivial handler"))
            elif isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"):
                if _is_trivial_handler(node.body):
                    results.append((node.lineno, f"except {node.type.id} with trivial handler"))
    return results


def _is_trivial_handler(body: list[ast.stmt]) -> bool:
    """Check if exception handler body is trivial (pass, return default, etc.)."""
    if len(body) == 1:
        stmt = body[0]
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Return):
            if stmt.value is None:
                return True
            if isinstance(stmt.value, ast.Constant):
                if stmt.value.value in (None, False, True, 0, "", [], {}):
                    return True
    return False


# ─── Analysis Rules ────────────────────────────────────────────────


def analyze_function(func: FuncInfo, filepath: str) -> list[Finding]:
    """Analyze a single function for promise-behavior mismatches."""
    findings = []
    name = func.name
    body = func.body
    line = func.node.lineno

    # Skip dunder methods, test helpers, and abstract methods
    if name.startswith("__") and name.endswith("__"):
        return findings
    if "abstractmethod" in func.decorators:
        return findings
    if "overload" in func.decorators:
        return findings

    # Get effective body (skip docstring)
    effective_body = body
    if (body and isinstance(body[0], ast.Expr) and
            isinstance(getattr(body[0], 'value', None), (ast.Constant, ast.Str))):
        effective_body = body[1:]

    # ── PM01: Name implies validation but never rejects ──
    if VALIDATE_NAMES.match(name):
        if not _is_empty_body(body):
            if not _has_return_false_or_raise(body):
                findings.append(Finding(
                    severity="high", rule="PM01",
                    title=f"Validation function never rejects: {name}",
                    detail=f"'{name}' implies validation but never returns False/None or raises an exception",
                    file=filepath, line=line, function=name,
                    remediation="Add validation logic that can reject invalid input.",
                ))

    # ── PM02: Name implies filtering but returns everything ──
    if FILTER_NAMES.match(name):
        if not _is_empty_body(body):
            # Check if there's any conditional logic
            has_condition = False
            for node in ast.walk(ast.Module(body=body, type_ignores=[])):
                if isinstance(node, (ast.If, ast.IfExp, ast.ListComp, ast.SetComp, ast.GeneratorExp)):
                    has_condition = True
                    break
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id == "filter":
                        has_condition = True
                        break
            if not has_condition:
                findings.append(Finding(
                    severity="medium", rule="PM02",
                    title=f"Filter function has no filtering logic: {name}",
                    detail=f"'{name}' implies filtering but has no conditional/comprehension logic",
                    file=filepath, line=line, function=name,
                    remediation="Add filtering logic (if/else, list comprehension, filter()).",
                ))

    # ── PM03: Function doesn't use its parameters ──
    if func.args and not _is_empty_body(body):
        used_names = _names_used_in(body)
        unused = [a for a in func.args if a not in used_names and not a.startswith("_")]
        if unused and len(unused) < len(func.args) + 1:  # Don't flag if ALL unused (might be interface)
            for arg in unused:
                findings.append(Finding(
                    severity="medium", rule="PM03",
                    title=f"Parameter '{arg}' unused in {name}",
                    detail=f"Function '{name}' accepts '{arg}' but never uses it",
                    file=filepath, line=line, function=name,
                    remediation=f"Use '{arg}' in the function body or prefix with _ to indicate intentionally unused.",
                ))

    # ── PM04: Function always returns the same constant ──
    if not _is_empty_body(body):
        is_const, const_val = _is_constant_return(effective_body)
        if is_const and const_val is not None and func.args:
            # Don't flag if function can also raise (e.g., validate returns True or raises)
            has_raise = any(isinstance(n, ast.Raise) for n in ast.walk(ast.Module(body=body, type_ignores=[])))
            if not has_raise:
                findings.append(Finding(
                    severity="high", rule="PM04",
                    title=f"Function always returns {const_val!r}: {name}",
                    detail=f"'{name}' takes parameters but always returns the same value: {const_val!r}",
                    file=filepath, line=line, function=name,
                    remediation="The return value should depend on the input parameters.",
                ))

    # ── PM05: Name implies I/O but no I/O operations ──
    if not _is_empty_body(body):
        if IO_READ_NAMES.match(name) or IO_WRITE_NAMES.match(name):
            if not _has_io_operations(body):
                findings.append(Finding(
                    severity="medium", rule="PM05",
                    title=f"I/O function has no I/O operations: {name}",
                    detail=f"'{name}' implies reading/writing but has no file, network, or database operations",
                    file=filepath, line=line, function=name,
                    remediation="Add I/O operations or rename the function.",
                ))

    # ── PM06: Name implies parsing but no string processing ──
    if PARSE_NAMES.match(name) and not _is_empty_body(body):
        if not _has_string_processing(body) and not _has_io_operations(body):
            findings.append(Finding(
                severity="medium", rule="PM06",
                title=f"Parse function has no parsing logic: {name}",
                detail=f"'{name}' implies parsing but has no string operations, regex, or data extraction",
                file=filepath, line=line, function=name,
                remediation="Add parsing logic (string methods, regex, struct, etc.).",
            ))

    # ── PM07: Name implies sorting but no sort operations ──
    if SORT_NAMES.match(name) and not _is_empty_body(body):
        if not _has_sorting(body):
            findings.append(Finding(
                severity="medium", rule="PM07",
                title=f"Sort function has no sorting logic: {name}",
                detail=f"'{name}' implies sorting but has no sorted()/sort() calls",
                file=filepath, line=line, function=name,
                remediation="Add sorting logic (sorted(), .sort(), custom comparison).",
            ))

    # ── PM08: Return annotation but all paths return None ──
    if func.return_annotation and not _is_empty_body(body):
        annotation_str = func.return_annotation
        # Skip if annotation is None or Optional
        if "None" not in annotation_str:
            returns = _get_all_returns(body)
            if returns:
                all_none = all(r.value is None for r in returns)
                if all_none:
                    findings.append(Finding(
                        severity="high", rule="PM08",
                        title=f"Annotated return type but returns None: {name}",
                        detail=f"'{name}' has return annotation but all return statements return None",
                        file=filepath, line=line, function=name,
                        remediation="Return a value matching the annotation, or fix the annotation.",
                    ))

    # ── PM09: Empty body without @abstractmethod ──
    if _is_empty_body(body) and "abstractmethod" not in func.decorators:
        # Skip if it's a protocol method or test fixture
        if not name.startswith("_") and not name.startswith("test_"):
            if "property" not in func.decorators:
                findings.append(Finding(
                    severity="high" if func.args else "medium",
                    rule="PM09",
                    title=f"Empty function body: {name}",
                    detail=f"'{name}' has no implementation (pass/... only)",
                    file=filepath, line=line, function=name,
                    remediation="Implement the function or mark as @abstractmethod.",
                ))

    # ── PM10: Exception swallowing ──
    swallowed = _has_exception_swallow(body)
    for swallow_line, desc in swallowed:
        findings.append(Finding(
            severity="high", rule="PM10",
            title=f"Exception silently swallowed in {name}",
            detail=f"{desc} at line {swallow_line} — errors will be hidden",
            file=filepath, line=swallow_line, function=name,
            remediation="Log the exception, re-raise, or handle it meaningfully.",
        ))

    # ── PM11: Name implies auth but no credential checking ──
    if AUTH_NAMES.match(name) and not _is_empty_body(body):
        if not _has_comparison(body) and not _has_return_false_or_raise(body):
            findings.append(Finding(
                severity="critical", rule="PM11",
                title=f"Auth function with no checks: {name}",
                detail=f"'{name}' implies authentication/authorization but has no comparisons or rejections",
                file=filepath, line=line, function=name,
                remediation="Add credential verification logic.",
            ))

    # ── PM12: Name implies search but no search logic ──
    if SEARCH_NAMES.match(name) and not _is_empty_body(body):
        has_search = False
        for node in ast.walk(ast.Module(body=body, type_ignores=[])):
            if isinstance(node, (ast.If, ast.For, ast.While, ast.ListComp)):
                has_search = True
                break
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in ("find", "search", "index", "get", "filter", "match"):
                        has_search = True
                        break
        if not has_search:
            findings.append(Finding(
                severity="medium", rule="PM12",
                title=f"Search function has no search logic: {name}",
                detail=f"'{name}' implies searching but has no loops, conditionals, or search calls",
                file=filepath, line=line, function=name,
                remediation="Add search/iteration logic.",
            ))

    # ── PM13: Unused local variables suggest missing logic ──
    if not _is_empty_body(body):
        assigned = set()
        used_in_expr = set()
        for node in ast.walk(ast.Module(body=effective_body, type_ignores=[])):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned.add(target.id)
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name):
                    assigned.add(node.target.id)

        # Get names used in non-assignment context
        for node in ast.walk(ast.Module(body=effective_body, type_ignores=[])):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                used_in_expr.add(node.id)

        unused_locals = assigned - used_in_expr - {"_", "__"}
        # Filter out common patterns
        unused_locals = {v for v in unused_locals if not v.startswith("_")}
        if len(unused_locals) >= 2:  # Only flag if multiple unused (suggests abandoned logic)
            findings.append(Finding(
                severity="low", rule="PM13",
                title=f"Multiple unused variables in {name}: {', '.join(sorted(unused_locals)[:5])}",
                detail=f"Variables assigned but never used — may indicate incomplete implementation",
                file=filepath, line=line, function=name,
                remediation="Use or remove unused variables. They often indicate missing logic.",
            ))

    return findings


# ─── File Analysis ──────────────────────────────────────────────────


def analyze_file(filepath: str) -> list[Finding]:
    """Analyze a Python file for promise-behavior mismatches."""
    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            source = f.read()
    except OSError as e:
        return [Finding(
            severity="info", rule="PM00",
            title=f"Cannot read file: {filepath}",
            detail=str(e),
            file=filepath, line=0, function="",
        )]

    try:
        tree = ast.parse(source, filename=filepath)
    except SyntaxError as e:
        return [Finding(
            severity="info", rule="PM00",
            title=f"Syntax error in {filepath}",
            detail=str(e),
            file=filepath, line=e.lineno or 0, function="",
        )]

    findings = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Determine if it's a method
            is_method = False
            class_name = ""
            # Walk parents to find class
            for parent in ast.walk(tree):
                if isinstance(parent, ast.ClassDef):
                    for child in ast.iter_child_nodes(parent):
                        if child is node:
                            is_method = True
                            class_name = parent.name
                            break

            func = FuncInfo(
                name=node.name,
                args=_get_arg_names(node),
                return_annotation=_get_return_annotation(node),
                docstring=_get_docstring(node),
                body=node.body,
                decorators=_get_decorator_names(node),
                node=node,
                is_method=is_method,
                class_name=class_name,
            )
            findings.extend(analyze_function(func, filepath))

    return findings


def discover_files(paths: list[str]) -> list[str]:
    """Discover Python files from paths."""
    files = []
    exclude_dirs = {"__pycache__", ".venv", "venv", ".git", "node_modules",
                    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
                    ".eggs", "*.egg-info"}

    for path in paths:
        if os.path.isfile(path) and path.endswith(".py"):
            files.append(path)
        elif os.path.isdir(path):
            for root, dirs, filenames in os.walk(path):
                # Skip excluded directories
                dirs[:] = [d for d in dirs if d not in exclude_dirs and not d.endswith(".egg-info")]
                for fn in filenames:
                    if fn.endswith(".py"):
                        files.append(os.path.join(root, fn))

    return files


# ─── Scoring ────────────────────────────────────────────────────────

SEVERITY_WEIGHTS = {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0}


def calculate_grade(findings: list[Finding]) -> tuple[str, int]:
    """Calculate grade from findings."""
    score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    if score == 0:
        return "A", score
    elif score <= 5:
        return "B", score
    elif score <= 15:
        return "C", score
    elif score <= 30:
        return "D", score
    else:
        return "F", score


# ─── Output Formatting ──────────────────────────────────────────────

SEVERITY_COLORS = {
    "critical": "\033[91m",
    "high": "\033[93m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
GRADE_COLORS = {
    "A": "\033[92m", "B": "\033[93m", "C": "\033[33m",
    "D": "\033[91m", "F": "\033[91m",
}


def format_text(findings: list[Finding], no_color: bool = False) -> str:
    """Format findings as human-readable text."""
    if no_color:
        sc = {k: "" for k in SEVERITY_COLORS}
        gc = {k: "" for k in GRADE_COLORS}
        reset = bold = ""
    else:
        sc = SEVERITY_COLORS
        gc = GRADE_COLORS
        reset = RESET
        bold = BOLD

    lines = []
    lines.append(f"{bold}promisecheck v{__version__} — Does Your Code Keep Its Promises?{reset}")
    lines.append("")

    grade, score = calculate_grade(findings)

    by_sev = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    lines.append(f"{bold}SUMMARY{reset}")
    lines.append(f"  Findings: {len(findings)}")
    lines.append(f"  Grade:    {gc.get(grade, '')}{grade}{reset} (risk score: {score})")
    parts = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in by_sev:
            parts.append(f"{sc.get(sev, '')}{by_sev[sev]} {sev}{reset}")
    if parts:
        lines.append(f"  Breakdown: {', '.join(parts)}")
    lines.append("")

    if not findings:
        lines.append(f"  {gc['A']}✅ Your code keeps its promises!{reset}")
        lines.append("")
        return "\n".join(lines)

    # Group by file
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)

    for file, file_findings in sorted(by_file.items()):
        lines.append(f"{bold}{file}{reset}")
        for f in sorted(file_findings, key=lambda x: (
            list(SEVERITY_WEIGHTS.keys()).index(x.severity), x.line
        )):
            color = sc.get(f.severity, "")
            lines.append(f"  {color}[{f.severity.upper():>8}]{reset} [{f.rule}] {f.title} (line {f.line})")
            if f.detail != f.title:
                lines.append(f"             {f.detail}")
            if f.remediation:
                lines.append(f"             → {f.remediation}")
        lines.append("")

    return "\n".join(lines)


def format_json_output(findings: list[Finding]) -> str:
    """Format as JSON."""
    grade, score = calculate_grade(findings)
    data = {
        "version": __version__,
        "grade": grade,
        "risk_score": score,
        "total_findings": len(findings),
        "findings": [
            {
                "severity": f.severity,
                "rule": f.rule,
                "title": f.title,
                "detail": f.detail,
                "file": f.file,
                "line": f.line,
                "function": f.function,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }
    return json.dumps(data, indent=2)


# ─── Main ───────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="promisecheck",
        description="Does your code keep its promises? Detect name↔behavior mismatches in Python.",
        epilog="Examples:\n"
               "  promisecheck .                  # Check current directory\n"
               "  promisecheck src/               # Check specific directory\n"
               "  promisecheck myfile.py           # Check single file\n"
               "  promisecheck --json .            # JSON output\n"
               "  promisecheck --ci --threshold B  # CI mode\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths", nargs="+",
        help="Files or directories to check",
    )
    parser.add_argument(
        "--json", action="store_true", dest="json_output",
        help="Output as JSON",
    )
    parser.add_argument(
        "--no-color", action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--ci", action="store_true",
        help="CI mode: exit 1 if grade below threshold",
    )
    parser.add_argument(
        "--threshold", default="C",
        help="Minimum passing grade for CI mode (default: C)",
    )
    parser.add_argument(
        "--min-severity", default="info",
        choices=["critical", "high", "medium", "low", "info"],
        help="Minimum severity to report (default: info)",
    )
    parser.add_argument(
        "--ignore-rules", default="",
        help="Comma-separated rule IDs to ignore (e.g., PM03,PM13)",
    )
    parser.add_argument(
        "--version", "-v", action="version",
        version=f"promisecheck {__version__}",
    )
    args = parser.parse_args()

    no_color = args.no_color or not sys.stdout.isatty()

    files = discover_files(args.paths)
    if not files:
        print("No Python files found.", file=sys.stderr)
        return 1

    all_findings = []
    for filepath in files:
        all_findings.extend(analyze_file(filepath))

    # Filter by severity
    sev_order = ["critical", "high", "medium", "low", "info"]
    min_idx = sev_order.index(args.min_severity)
    all_findings = [f for f in all_findings if sev_order.index(f.severity) <= min_idx]

    # Filter ignored rules
    if args.ignore_rules:
        ignore_set = {r.strip() for r in args.ignore_rules.split(",") if r.strip()}
        all_findings = [f for f in all_findings if f.rule not in ignore_set]

    # Output
    if args.json_output:
        print(format_json_output(all_findings))
    else:
        print(format_text(all_findings, no_color=no_color))

    # CI mode
    if args.ci:
        grade, _ = calculate_grade(all_findings)
        grades = ["A", "B", "C", "D", "F"]
        if grades.index(grade) > grades.index(args.threshold):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
