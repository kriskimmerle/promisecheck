# promisecheck 🤝

**Does your code keep its promises?**

Static analysis that catches the #1 problem with AI-generated code: it *looks* right but doesn't *work* right. Functions named `validate_email` that never validate, `save_data` that never saves, `authenticate` that always returns True.

promisecheck detects **name↔behavior mismatches** — when what your code says it does and what it actually does don't match.

## The Problem

[46% of developers distrust AI-generated code](https://www.globenewswire.com/news-release/2026/02/04/3232129/0/en/). AI is great at generating code that *looks* right — good names, clean structure, proper docstrings. But:

```python
def validate_email(email):
    return True  # "Validates" by accepting everything

def authenticate(username, password):
    return True  # "Authenticates" by trusting everyone

def save_config(config):
    return config.copy()  # "Saves" to nowhere

def filter_inactive(users):
    return users  # "Filters" by keeping everything
```

These all pass type checkers, linters, and most code review. **promisecheck catches them.**

## Installation

```bash
# Just copy the single file — zero dependencies
curl -O https://raw.githubusercontent.com/kriskimmerle/promisecheck/main/promisecheck.py
chmod +x promisecheck.py

# Or clone
git clone https://github.com/kriskimmerle/promisecheck.git
```

Requires Python 3.9+. No pip install needed.

## Quick Start

```bash
# Check current directory
python3 promisecheck.py .

# Check specific file
python3 promisecheck.py myapp.py

# JSON output
python3 promisecheck.py --json src/

# CI mode — fail if grade below B
python3 promisecheck.py --ci --threshold B src/
```

## Example Output

```
promisecheck v0.1.0 — Does Your Code Keep Its Promises?

SUMMARY
  Findings: 13
  Grade:    F (risk score: 82)
  Breakdown: 1 critical, 3 high, 9 medium

app.py
  [CRITICAL] [PM11] Auth function with no checks: authenticate (line 6)
             'authenticate' implies authentication/authorization but has no comparisons or rejections
             → Add credential verification logic.
  [    HIGH] [PM01] Validation function never rejects: validate_email (line 3)
             'validate_email' implies validation but never returns False/None or raises an exception
             → Add validation logic that can reject invalid input.
  [  MEDIUM] [PM05] I/O function has no I/O operations: save_config (line 9)
             'save_config' implies reading/writing but has no file, network, or database operations
             → Add I/O operations or rename the function.
  [  MEDIUM] [PM02] Filter function has no filtering logic: filter_inactive (line 12)
             'filter_inactive' implies filtering but has no conditional/comprehension logic
             → Add filtering logic (if/else, list comprehension, filter()).
```

## Rules

| Rule | Severity | What It Catches |
|------|----------|-----------------|
| **PM01** | High | Validation function that never rejects (no False/raise) |
| **PM02** | Medium | Filter function with no filtering logic |
| **PM03** | Medium | Function doesn't use one or more parameters |
| **PM04** | High | Function always returns the same constant |
| **PM05** | Medium | I/O-named function with no I/O operations |
| **PM06** | Medium | Parse function with no string/regex processing |
| **PM07** | Medium | Sort function with no sorting logic |
| **PM08** | High | Return type annotation but all paths return None |
| **PM09** | High/Med | Empty function body without @abstractmethod |
| **PM10** | High | Exception silently swallowed (except: pass) |
| **PM11** | Critical | Auth function with no credential checking |
| **PM12** | Medium | Search function with no search logic |
| **PM13** | Low | Multiple unused variables (suggests missing logic) |

## Grading

| Grade | Risk Score | Meaning |
|-------|-----------|---------|
| A | 0 | Your code keeps its promises ✅ |
| B | 1-5 | Minor mismatches |
| C | 6-15 | Several broken promises |
| D | 16-30 | Significant trust issues |
| F | 31+ | Code says one thing, does another |

## CLI Options

```
promisecheck [OPTIONS] PATH [PATH...]

Options:
  --json              Output as JSON
  --no-color          Disable colored output
  --ci                CI mode: exit 1 if grade below threshold
  --threshold GRADE   Minimum passing grade (default: C)
  --min-severity SEV  Minimum severity to report (default: info)
  --ignore-rules IDs  Comma-separated rules to skip (e.g., PM03,PM13)
  -v, --version       Show version
```

## CI/CD Integration

### GitHub Actions

```yaml
- name: Promise Check
  run: |
    python3 promisecheck.py --ci --threshold B src/
```

### Pre-commit

```yaml
- repo: local
  hooks:
    - id: promisecheck
      name: promisecheck
      entry: python3 promisecheck.py --ci --threshold C
      language: system
      types: [python]
```

## Why This Exists

Existing Python linters check:
- **Style** (ruff, flake8) — Is the code formatted correctly?
- **Types** (mypy, pyright) — Are the types consistent?
- **Security** (bandit, semgrep) — Are there known vulnerable patterns?
- **Complexity** (radon, mccabe) — Is the code too complex?

None of them check: **Does the code actually do what its name promises?**

A function named `validate_email` that returns `True` passes all of these tools. promisecheck is the only one that flags it.

## Smart Enough to Avoid False Positives

- Skips `__dunder__` methods
- Skips `@abstractmethod` and `@overload` decorated functions
- Skips `_private` helper functions for PM09
- Skips test functions (`test_*`) for PM09
- Ignores `self`/`cls` in parameter checks
- Recognizes `raise` as valid validation rejection
- Doesn't flag constant returns on no-parameter functions

## Zero Dependencies

Single Python file. Python 3.9+ stdlib only. No pip, no venv, no setup. Just works.

## License

MIT
