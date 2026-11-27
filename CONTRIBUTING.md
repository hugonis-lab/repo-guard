# Contributing to Repo Guard

Thank you for contributing to Repo Guard. This guide covers local setup, running the test suite, code style and hygiene rules, and pull request expectations.

## Prerequisites

- Python `>= 3.10` (declared in `pyproject.toml`; CI verifies Python 3.11 and 3.12)
- Git
- Zero third-party Python packages. Runtime and tests use the Python standard library only.

## Local Setup

Clone the repository and make the CLI wrapper executable:

```bash
git clone https://github.com/hugonis-lab/repo-guard.git
cd repo-guard
chmod +x bin/repo-guard
```

Optionally symlink the wrapper into `$HOME/.local/bin` so `repo-guard` is available on your `PATH`:

```bash
ln -sf "$PWD/bin/repo-guard" "$HOME/.local/bin/repo-guard"
```

Keep machine-local patterns outside Git. Copy or review [`.env.example`](.env.example) if you need to override `REPO_GUARD_CONFIG` or `REPO_GUARD_BIN`, or initialize your local config with:

```bash
repo-guard init-local
```

## Running Tests and Audits

Run the full unit test suite before opening a pull request:

```bash
python3 -m unittest discover -s tests
```

For verbose output (matching CI):

```bash
python3 -m unittest discover -s tests -v
```

Run the strict self-audit to verify zero hygiene or secret-leak findings across the repository:

```bash
python3 bin/repo-guard audit-repo --strict .
```

Both CI workflows in `.github/workflows/ci.yml` and `.forgejo/workflows/ci.yml` run these exact commands on every push and pull request.

## Repository Layout

- `bin/repo-guard`: standalone CLI entry point
- `repo_guard/cli.py`: command parser and subcommands (`init-local`, `check-staged`, `check-commit-msg`, `check-push`, `audit-repo`)
- `repo_guard/config.py`: XDG private pattern loading, `init-local`, and `.repo-guard.json` policy resolution
- `repo_guard/scanner.py`: deterministic leak rules, redaction, and hard-ceiling enforcement
- `repo_guard/emoji.py`: `RG-UI-001` Unicode emoji detector for user-facing UI source files
- `repo_guard/git_ops.py`: Git staged, commit-message, push-range, and history inspection
- `tests/`: standard library `unittest` suites (`test_cli.py`, `test_emoji.py`, `test_git_ops.py`, `test_repo_guard.py`)

## Style and Hygiene Rules

1. **Standard library only**: Keep `dependencies = []` in `pyproject.toml`. Do not add third-party packages for runtime or unit tests.
2. **Typed, deterministic Python**: Start modules with `from __future__ import annotations`, type public functions clearly, and keep scans deterministic with zero network calls.
3. **Linear-time patterns**: Avoid nested quantifiers or backtracking-prone regular expressions in `scanner.py` and `emoji.py`.
4. **Hard-ceiling invariants**: Never allow `.repo-guard.json` to weaken or disable hard-ceiling rule categories (`secret`, `tailnet_fqdn`, `private_ip`, `home_path`, `personal_identity`).
5. **12-Factor portability**: Never commit personal details, `/home/<user>` paths, private hostnames, LAN/tailnet IPs, `.env` files, or live secrets. Use `example.com`, `127.0.0.1`, or `192.0.2.x` in tests, and never pass `--no-verify`.
6. **Zero emojis**: Keep CLI output, docs, and UI-facing fixtures free of Unicode emojis.
7. **Changelog discipline**: Record user-visible additions, rule changes, and fixes under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md). Strict audits enforce a non-empty root `CHANGELOG.md` via `RG-DOC-001`.

## Pull Requests

1. Create a focused branch from `main` for one logical change.
2. Write concise Conventional Commit subjects (for example, `fix(scanner): tighten token boundary matching` or `test(cli): cover strict JSON output`).
3. Add or update unit tests covering any new rule, CLI option, or bug fix.
4. Confirm `python3 -m unittest discover -s tests` and `python3 bin/repo-guard audit-repo --strict .` both exit `0` before requesting review.

## Security and Community

- Report vulnerabilities privately according to [`SECURITY.md`](SECURITY.md).
- Follow the community standards in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
