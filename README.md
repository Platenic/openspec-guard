# openspec-guard

Technology-agnostic Python CLI and reusable GitHub Actions workflows for **OpenSpec Spec-as-Source** repositories.

- **Zero runtime dependencies** (Python 3.10+ standard library only).
- **Language- and platform-agnostic** — works with Python, TypeScript/Node, Go, Rust, Swift, Java, or any other stack.
- **Decoupled by design** — enforced by automated guardrail tests so this package never depends on downstream repositories or stack-specific tooling.

## Console Entry Points

| Command | Purpose |
| --- | --- |
| `openspec-guard` | Deterministic enforcement engine (`validate`, `lock`, `verify`, `status`, `check-commit-msg`, `prepare-commit-msg`, `run-tests`) |
| `openspec-spec` | Workflow CLI orchestrating `git`, `openspec`, `openspec-guard`, semantic audit, and template sync |
| `openspec-semantic-audit` | Optional zero-dependency LLM semantic drift auditor (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `GEMINI_API_KEY`) |
| `openspec-configure-ruleset` | Configure or audit GitHub branch rulesets for strict Spec-as-Source enforcement |

## Installation

### From PyPI (recommended)

```bash
pipx install openspec-guard
# or
uv tool install openspec-guard
# or isolated venv + symlinks in ~/.local/bin (avoids PEP 668 conflicts)
VENV="${XDG_DATA_HOME:-$HOME/.local/share}/openspec-guard/venv"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --upgrade "openspec-guard>=1,<2"
mkdir -p "$HOME/.local/bin"
for bin in openspec-guard openspec-spec openspec-semantic-audit openspec-configure-ruleset; do
  ln -sf "$VENV/bin/$bin" "$HOME/.local/bin/$bin"
done
```

### From GitHub (alternative)

```bash
pipx install "git+https://github.com/Platenic/openspec-guard.git@v1"
# or
uv tool install "git+https://github.com/Platenic/openspec-guard.git@v1"
```

### From GitHub Release Wheel

Download `openspec_guard-<version>-py3-none-any.whl` from [GitHub Releases](https://github.com/Platenic/openspec-guard/releases) and install it with `pip` or `pipx`.

## Reusable GitHub Actions Workflows

### Spec Guard (`.github/workflows/spec-guard.yml`)

```yaml
name: Spec Guard

on:
  pull_request:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  spec-guard:
    name: Spec Guard
    uses: Platenic/openspec-guard/.github/workflows/reusable-spec-guard.yml@v1
    with:
      runs-on: ubuntu-latest
      # Optional: pin an exact PyPI version (defaults to "openspec-guard>=1,<2"):
      # guard-package: "openspec-guard==1.0.1"
      # Optional: install from a GitHub ref instead of PyPI:
      # guard-ref: "v1"
      # Optional: install project toolchain/deps before running checks:
      # setup-command: "npm ci"
      # Optional: additional repo-specific lint/check command:
      # extra-check-command: "npm run lint"
```

With job `name: Spec Guard` calling the reusable workflow's `OpenSpec & Spec-as-Source Guard` job, GitHub reports the required status check context as:

```text
Spec Guard / OpenSpec & Spec-as-Source Guard
```

### Optional Semantic Drift Audit (`.github/workflows/spec-semantic-audit.yml`)

```yaml
name: Spec Semantic Drift Audit

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
    branches: [main]
    paths:
      - "openspec/specs/**"
      - "src/**"
      - "tests/**"
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write

jobs:
  semantic-audit:
    name: Semantic Drift Audit
    uses: Platenic/openspec-guard/.github/workflows/reusable-spec-semantic-audit.yml@v1
    with:
      skip-drafts: true
      anthropic-model: ${{ vars.ANTHROPIC_MODEL }}
      openai-model: ${{ vars.OPENAI_MODEL }}
      gemini-model: ${{ vars.GEMINI_MODEL }}
    secrets: inherit
```

#### Keeping the audit cheap

- **Unchanged capabilities are not audited again.** Each group of capabilities that share files is fingerprinted (spec, target files, prompt, model). A passing fingerprint is cached; failures are never cached. Delete the repository's `semantic-audit-*` Actions caches to force a full audit.
- **Drafts and superseded pushes are skipped.** Open pull requests as drafts and mark them ready when finished. `skip-drafts: true` needs `ready_for_review` in `types`, or a ready pull request is never audited.
- **Translation catalogs are not sent** (`*.xcstrings`, `*.strings`, `*.stringsdict`), so check them with deterministic tooling. Set `semantic_audit_exclude` (a list of globs) in `openspec/spec-policy.json` to replace that list; `[]` sends everything.

## PyPI Trusted Publishing Activation

`.github/workflows/release.yml` always publishes `.whl` and `.tar.gz` assets to GitHub Releases and updates the floating major tag (e.g. `v1`). To also publish to PyPI automatically on `v*.*.*` tags:

1. On **pypi.org**, register a **Pending Publisher** (Trusted Publisher):
   - Owner: `Platenic`
   - Repository: `openspec-guard`
   - Workflow filename: `release.yml`
   - Environment name: `pypi`
2. In GitHub **Settings → Environments**, create an environment named `pypi`.
3. In GitHub **Settings → Secrets and variables → Actions → Variables**, set:
   - `ENABLE_PYPI_PUBLISH` = `true`

## Development & Guardrails

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py' -v
```

`tests/test_decoupling_guardrails.py` runs in CI and fails if:
- `pyproject.toml` declares any third-party runtime dependencies.
- Any tracked file references downstream org-specific repositories or tooling.
- Any language-specific build manifest or toolchain invocation leaks into `src/` or `.github/workflows/`.

## License

MIT — see [LICENSE](LICENSE).
