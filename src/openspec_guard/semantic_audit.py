#!/usr/bin/env python3
"""Optional LLM-powered semantic drift auditor for Spec-as-Source repositories.

Compares canonical OpenSpec specifications against their locked generated code,
tests, and git diff to catch semantic drift that deterministic hash checks cannot
detect (missing requirements, subtle contradictions, or unrequested behavior).

Uses only Python 3 stdlib (urllib.request) — no extra packages required.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ZERO_SHA = "0" * 40
MAX_FILE_CHARS = 24_000
MAX_DIFF_CHARS = 40_000
# Translation catalogs are large, and a language model adds little over deterministic localization checks.
# `semantic_audit_exclude` in the policy file replaces this list (`[]` sends everything).
DEFAULT_EXCLUDE = ("*.xcstrings", "*.strings", "*.stringsdict")
CACHE_FORMAT = 1
MAX_CACHE_ENTRIES = 500
DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-20250514"
DEFAULT_OPENAI_MODEL = "gpt-4o"
DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"

SYSTEM_PROMPT = """You are a strict Spec-as-Source semantic drift auditor.
Your job is to verify that generated implementation code and tests faithfully and completely satisfy the canonical OpenSpec specifications, without contradictions or unrequested behavior.

Respond with STRICT JSON only (no prose outside the JSON object) matching this schema:
{
  "status": "PASS" | "FAIL",
  "summary": "Concise 1-3 sentence verdict.",
  "missing_requirements": ["[REQ-XXX] explanation of missing or incomplete implementation/test"],
  "contradictions": ["[REQ-XXX] explanation of behavior that contradicts the spec"],
  "unrequested_behavior": ["explanation of significant undocumented behavior not justified by the spec"]
}

Rules:
- Use "FAIL" if ANY requirement is missing/untested, contradicted, or if there is material unrequested behavior.
- Use "PASS" only when implementation and tests align closely with every requirement and scenario.
- Keep findings concrete, citing requirement IDs and file paths.
- Verify every #### Scenario: clause, boundary inequality, sign, unit, tolerance, and error/edge case has a direct verifying assertion in the owning spec's declared @test file(s) (indirect coverage in another capability's tests is NOT sufficient).
"""


def _run_git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(root),
        text=True,
        capture_output=True,
        check=False,
    )


def _detect_provider(requested: str) -> tuple[str, str] | tuple[None, None]:
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()

    if requested == "anthropic":
        return ("anthropic", anthropic_key) if anthropic_key else (None, None)
    if requested == "openai":
        return ("openai", openai_key) if openai_key else (None, None)
    if requested == "gemini":
        return ("gemini", gemini_key) if gemini_key else (None, None)
    if anthropic_key:
        return ("anthropic", anthropic_key)
    if openai_key:
        return ("openai", openai_key)
    if gemini_key:
        return ("gemini", gemini_key)
    return (None, None)


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


TARGET_LINE_RE = re.compile(r"^\s*-\s+`@(generate|test)`\s+`([^`]+)`\s*$")


def _parse_spec_targets(spec_path: Path) -> tuple[list[str], list[str]]:
    """Extract declared @generate and @test relative paths from a canonical spec."""
    code_targets: list[str] = []
    test_targets: list[str] = []
    if not spec_path.is_file():
        return code_targets, test_targets
    for line in spec_path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = TARGET_LINE_RE.match(line)
        if not match:
            continue
        kind, rel = match.group(1), match.group(2).strip().lstrip("./")
        if kind == "generate":
            code_targets.append(rel)
        else:
            test_targets.append(rel)
    return code_targets, test_targets


def collect_audit_bundle(
    root: Path,
    base_ref: str,
    head_ref: str,
    *,
    working_tree: bool = False,
) -> tuple[str, list[str], dict[str, dict[str, list[str]]]]:
    """Collect changed specs, associated code/test targets, diff, and target manifest.

    Discovers specs from both `openspec/spec-lock.json` and canonical spec `### Targets`
    sections so newly added or unlocked specs and targets are included before locking.
    """
    policy_path = root / "openspec/spec-policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8")) if policy_path.is_file() else {}
    spec_dir = str(policy.get("spec_dir", "openspec/specs")).rstrip("/")
    lockfile_rel = str(policy.get("lockfile", "openspec/spec-lock.json"))
    code_dirs = tuple(str(d).rstrip("/") for d in policy.get("managed_code_dirs", ["src"]))
    test_dirs = tuple(str(d).rstrip("/") for d in policy.get("managed_test_dirs", ["tests"]))

    exclude = _exclude_patterns(policy)
    base = "" if (not base_ref or base_ref == ZERO_SHA) else base_ref
    head = head_ref or "HEAD"

    if working_tree:
        untracked_proc = _run_git(
            root,
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            spec_dir,
            *code_dirs,
            *test_dirs,
        )
        untracked_files = [p for p in untracked_proc.stdout.split("\0") if p] if untracked_proc.returncode == 0 else []
        if base:
            changed_proc = _run_git(root, "diff", "--name-only", "-z", base)
            diff_proc = _run_git(root, "diff", base, "--", spec_dir, *code_dirs, *test_dirs)
            tracked_changed = [p for p in changed_proc.stdout.split("\0") if p] if changed_proc.returncode == 0 else []
            changed_files = sorted(set(tracked_changed) | set(untracked_files))
            diff_text = diff_proc.stdout if diff_proc.returncode == 0 else ""
        else:
            tracked_proc = _run_git(root, "ls-files", "-z", "--", spec_dir, *code_dirs, *test_dirs)
            tracked_files = [p for p in tracked_proc.stdout.split("\0") if p] if tracked_proc.returncode == 0 else []
            changed_files = sorted(set(tracked_files) | set(untracked_files))
            diff_text = "(full working tree snapshot — no base ref provided)"
    elif base:
        changed_proc = _run_git(root, "diff", "--name-only", "-z", f"{base}..{head}")
        diff_proc = _run_git(root, "diff", f"{base}..{head}", "--", spec_dir, *code_dirs, *test_dirs)
        changed_files = [p for p in changed_proc.stdout.split("\0") if p] if changed_proc.returncode == 0 else []
        diff_text = diff_proc.stdout if diff_proc.returncode == 0 else ""
    else:
        changed_proc = _run_git(root, "ls-files", "-z", "--", spec_dir, *code_dirs, *test_dirs)
        changed_files = [p for p in changed_proc.stdout.split("\0") if p] if changed_proc.returncode == 0 else []
        diff_text = "(full repository snapshot — no base ref provided)"

    lock_path = root / lockfile_rel
    lock_specs: dict[str, dict[str, object]] = {}
    if lock_path.is_file():
        try:
            lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
            if isinstance(lock_data, dict) and isinstance(lock_data.get("specs"), dict):
                lock_specs = {
                    k: v for k, v in lock_data["specs"].items() if isinstance(v, dict)
                }
        except json.JSONDecodeError:
            lock_specs = {}

    canonical_targets: dict[str, tuple[list[str], list[str]]] = {}
    spec_root = root / spec_dir
    if spec_root.is_dir():
        for spec_file in sorted(spec_root.rglob("spec.md")):
            if spec_file.is_file():
                rel = spec_file.relative_to(root).as_posix()
                canonical_targets[rel] = _parse_spec_targets(spec_file)

    # A change to an omitted file alone does not make a capability worth auditing.
    changed_files = [f for f in changed_files if not _is_excluded(f, exclude)]
    relevant_specs: set[str] = set()
    changed_set = set(changed_files)
    for f in changed_files:
        if f.startswith(f"{spec_dir}/") and f.endswith("/spec.md"):
            relevant_specs.add(f)

    for spec_rel, entry in lock_specs.items():
        code_map = entry.get("code", {})
        test_map = entry.get("tests", {})
        owned_paths = set()
        if isinstance(code_map, dict):
            owned_paths.update(code_map.keys())
        if isinstance(test_map, dict):
            owned_paths.update(test_map.keys())
        if spec_rel in changed_set or (owned_paths & changed_set):
            relevant_specs.add(spec_rel)

    for spec_rel, (declared_code, declared_tests) in canonical_targets.items():
        owned_paths = set(declared_code) | set(declared_tests)
        if spec_rel in changed_set or (owned_paths & changed_set):
            relevant_specs.add(spec_rel)

    if not relevant_specs:
        return "", [], {}

    sorted_specs = sorted(relevant_specs)
    targets_by_spec: dict[str, dict[str, list[str]]] = {}
    for spec_rel in sorted_specs:
        entry = lock_specs.get(spec_rel, {})
        lock_code = entry.get("code", {})
        lock_tests = entry.get("tests", {})
        declared_code, declared_tests = canonical_targets.get(spec_rel, ([], []))

        merged_code = set(declared_code)
        if isinstance(lock_code, dict):
            merged_code.update(lock_code.keys())
        merged_tests = set(declared_tests)
        if isinstance(lock_tests, dict):
            merged_tests.update(lock_tests.keys())

        targets_by_spec[spec_rel] = {"code": sorted(merged_code), "tests": sorted(merged_tests)}

    omitted = sorted(
        {f for t in targets_by_spec.values() for f in t["code"] + t["tests"] if _is_excluded(f, exclude)}
    )
    return _render_prompt(root, sorted_specs, targets_by_spec, diff_text, omitted), sorted_specs, targets_by_spec


def _exclude_patterns(policy: dict[str, object]) -> tuple[str, ...]:
    value = policy.get("semantic_audit_exclude", list(DEFAULT_EXCLUDE))
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("`semantic_audit_exclude` in the policy file must be a list of glob strings.")
    return tuple(value)


def _is_excluded(rel: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(rel, pattern) for pattern in patterns)


def _render_prompt(
    root: Path,
    specs: list[str],
    targets_by_spec: dict[str, dict[str, list[str]]],
    diff_text: str,
    omitted: list[str],
) -> str:
    parts: list[str] = ["## Git Diff (Scoped to Specs, Code, and Tests)", "```diff", _truncate(diff_text.strip(), MAX_DIFF_CHARS), "```", ""]
    if omitted:
        parts.append("## Omitted From This Review")
        parts.append("Checked by deterministic tooling, not by you. Do not report them, or their contents, as missing or unverified.")
        parts.extend(f"- `{rel}`" for rel in omitted)
        parts.append("")
    for spec_rel in specs:
        spec_file = root / spec_rel
        if spec_file.is_file():
            parts.append(f"## Canonical Spec: `{spec_rel}`")
            parts.append("```markdown")
            parts.append(_truncate(spec_file.read_text(encoding="utf-8", errors="replace"), MAX_FILE_CHARS))
            parts.append("```")
            parts.append("")
        targets = targets_by_spec[spec_rel]
        for section_label, file_list in (("Generated Code", targets["code"]), ("Generated Tests", targets["tests"])):
            for file_rel in file_list:
                fp = root / file_rel
                if file_rel not in omitted and fp.is_file():
                    parts.append(f"## {section_label}: `{file_rel}`")
                    parts.append("```")
                    parts.append(_truncate(fp.read_text(encoding="utf-8", errors="replace"), MAX_FILE_CHARS))
                    parts.append("```")
                    parts.append("")
    return "\n".join(parts)


def _group_specs(specs: list[str], targets_by_spec: dict[str, dict[str, list[str]]]) -> list[list[str]]:
    """Group specs that share a target file: auditing them apart reads shared code as unrequested."""
    groups: list[tuple[list[str], set[str]]] = []
    for spec in specs:
        members, files = [spec], set(targets_by_spec[spec]["code"] + targets_by_spec[spec]["tests"])
        for group in [g for g in groups if g[1] & files]:
            groups.remove(group)
            members += group[0]
            files |= group[1]
        groups.append((sorted(members), files))
    return sorted(members for members, _ in groups)


def build_audit_units(
    root: Path,
    base_ref: str,
    head_ref: str,
    *,
    working_tree: bool = False,
) -> list[tuple[list[str], str, str]]:
    """One (specs, prompt, content digest) per independently auditable group of capabilities."""
    _, specs, targets = collect_audit_bundle(root, base_ref, head_ref, working_tree=working_tree)
    if not specs:
        return []

    policy_path = root / "openspec/spec-policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8")) if policy_path.is_file() else {}
    exclude = _exclude_patterns(policy)
    managed = [str(policy.get("spec_dir", "openspec/specs"))]
    managed += [str(d) for d in policy.get("managed_code_dirs", ["src"])]
    managed += [str(d) for d in policy.get("managed_test_dirs", ["tests"])]
    managed = [d.rstrip("/") for d in managed]

    base = "" if (not base_ref or base_ref == ZERO_SHA) else base_ref
    revisions = ([base] if working_tree else [f"{base}..{head_ref or 'HEAD'}"]) if base else []

    changed: list[str] = []
    if revisions:
        proc = _run_git(root, "diff", "--name-only", "--no-renames", "-z", *revisions, "--", *managed)
        changed = [p for p in proc.stdout.split("\0") if p]
    if working_tree:
        proc = _run_git(root, "ls-files", "--others", "--exclude-standard", "-z", "--", *managed)
        changed += [p for p in proc.stdout.split("\0") if p]
    owned = set(specs) | {f for t in targets.values() for f in t["code"] + t["tests"]}
    # Changed or deleted files that no audited spec owns are shown to every group.
    unowned = sorted({f for f in changed if f not in owned and not _is_excluded(f, exclude)})

    units: list[tuple[list[str], str, str]] = []
    for group in _group_specs(specs, targets):
        files = sorted({f for spec in group for f in targets[spec]["code"] + targets[spec]["tests"]})
        omitted = [f for f in files if _is_excluded(f, exclude)]
        reviewed = sorted(set(group) | {f for f in files if f not in omitted} | set(unowned))
        if revisions:
            diff_text = _run_git(root, "--literal-pathspecs", "diff", *revisions, "--", *reviewed).stdout
        else:
            diff_text = "(full snapshot — no base ref provided)"
        prompt = _render_prompt(root, group, targets, diff_text, omitted)

        # Hash whole files, not the truncated prompt, and not the diff: the verdict is about content.
        digest = hashlib.sha256()
        for part in (SYSTEM_PROMPT, *group, *omitted):
            digest.update(part.encode("utf-8") + b"\0")
        for rel in reviewed:
            path = root / rel
            content = path.read_bytes() if path.is_file() else None
            marker = "missing" if content is None else hashlib.sha256(content).hexdigest()
            digest.update(f"{rel}\0{marker}\0".encode("utf-8"))
        units.append((group, prompt, digest.hexdigest()))
    return units


def _load_cache(path: Path | None) -> dict[str, object]:
    """Passing fingerprints. Anything unreadable or unexpected means "audit again"."""
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("format") == CACHE_FORMAT and isinstance(data.get("passed"), dict):
            return dict(data["passed"])
    except (OSError, ValueError, AttributeError):
        pass
    return {}


def _save_cache(path: Path | None, passed: dict[str, object]) -> None:
    if path is None:
        return
    recent = dict(list(passed.items())[-MAX_CACHE_ENTRIES:])
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as fh:
            json.dump({"format": CACHE_FORMAT, "passed": recent}, fh)
        os.replace(fh.name, path)
    except OSError as exc:
        print(f"WARNING: could not save the audit cache: {exc}", file=sys.stderr)


def _collect_context(
    root: Path,
    base_ref: str,
    head_ref: str,
    *,
    working_tree: bool = False,
) -> tuple[str, list[str]]:
    """Collect changed specs, associated locked code/tests, and diff."""
    prompt_context, specs_checked, _ = collect_audit_bundle(
        root,
        base_ref,
        head_ref,
        working_tree=working_tree,
    )
    return prompt_context, specs_checked


def build_local_agent_prompt(
    prompt_context: str,
    specs_checked: list[str],
    targets_by_spec: dict[str, dict[str, list[str]]],
    scope_desc: str,
) -> str:
    """Build a self-contained audit prompt for a fresh read-only local review subagent."""
    lines = [
        "# Local Spec-as-Source Semantic Drift Audit",
        "",
        f"Scope: `{scope_desc}`",
        "",
        "## System Instructions",
        SYSTEM_PROMPT.strip(),
        "",
        "## Audit Checklist (Verify Every Item)",
        "- Compare every added or modified requirement and `#### Scenario:` line-by-line against its owning `@generate` and `@test` files.",
        "- Verify exact numeric values, signs (`+` vs `-`), units, thresholds, and boundary inequalities (`<` vs `<=`).",
        "- Verify test tolerances match the spec strictly (never looser than specified).",
        "- Verify every `#### Scenario:` clause, edge case, and invalid/error input has a **direct verifying assertion inside the owning spec's declared `@test` file(s)** (indirect coverage in another capability's tests is NOT sufficient).",
        "- Verify no wording contradictions (including after spec edits or length compressions), no unrequested behavior, and no leftover removed APIs remain.",
        "- Read the listed files directly from the repository if any section below is truncated.",
        "",
        "## Targets to Audit",
    ]
    for spec_rel in specs_checked:
        targets = targets_by_spec.get(spec_rel, {"code": [], "tests": []})
        lines.append(f"- Canonical spec: `{spec_rel}`")
        for code_rel in targets.get("code", []):
            lines.append(f"  - `@generate`: `{code_rel}`")
        for test_rel in targets.get("tests", []):
            lines.append(f"  - `@test`: `{test_rel}`")
    lines.append("")
    lines.append(prompt_context.rstrip())
    return "\n".join(lines) + "\n"


def extract_json_payload(raw_text: str) -> dict[str, object]:
    """Parse JSON object from plain text or markdown-fenced LLM output."""
    text = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL | re.IGNORECASE)
    if fence_match:
        candidate = fence_match.group(1)
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end < start:
            raise ValueError("LLM response did not contain a JSON object.")
        candidate = text[start : end + 1]

    parsed = json.loads(candidate)
    if not isinstance(parsed, dict):
        raise ValueError("Parsed LLM response is not a JSON object.")

    status = str(parsed.get("status", "")).upper().strip()
    if status not in {"PASS", "FAIL"}:
        raise ValueError(f"Invalid audit status `{status}` (expected PASS or FAIL).")

    def _as_str_list(key: str) -> list[str]:
        val = parsed.get(key, [])
        if not isinstance(val, list):
            return [str(val)] if val else []
        return [str(item) for item in val if str(item).strip()]

    return {
        "status": status,
        "summary": str(parsed.get("summary", "")).strip(),
        "missing_requirements": _as_str_list("missing_requirements"),
        "contradictions": _as_str_list("contradictions"),
        "unrequested_behavior": _as_str_list("unrequested_behavior"),
    }


def render_markdown_report(
    result: dict[str, object],
    provider: str,
    model: str,
    specs_checked: list[str],
    reused: list[str] | None = None,
) -> str:
    status = str(result["status"])
    badge = "PASS" if status == "PASS" else "FAIL"
    lines = [
        f"## Spec-as-Source Semantic Drift Audit: **{badge}**",
        "",
        f"- **Provider / Model**: `{provider}` / `{model}`",
        f"- **Specs audited**: {', '.join(f'`{s}`' for s in specs_checked) or '(none)'}",
        *([f"- **Unchanged since a passing audit**: {', '.join(f'`{s}`' for s in reused)}"] if reused else []),
        f"- **Summary**: {result.get('summary') or '(none)'}",
        "",
    ]

    for heading, key in (
        ("Missing Requirements", "missing_requirements"),
        ("Contradictions", "contradictions"),
        ("Unrequested Behavior", "unrequested_behavior"),
    ):
        items = result.get(key, [])
        if isinstance(items, list) and items:
            lines.append(f"### {heading}")
            for item in items:
                lines.append(f"- {item}")
            lines.append("")

    if status == "PASS":
        lines.append("No semantic drift detected.")
    else:
        lines.append("Please update the specification or regenerate the affected code/tests to resolve the drift above.")

    return "\n".join(lines).strip() + "\n"


TRANSIENT_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})


def _urlopen_with_retry(req: urllib.request.Request, *, timeout: int = 120, attempts: int = 3) -> bytes:
    last_exc: Exception | None = None
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in TRANSIENT_HTTP_STATUSES or attempt == attempts - 1:
                raise
        except urllib.error.URLError as exc:
            last_exc = exc
            if attempt == attempts - 1:
                raise
        time.sleep(2 ** attempt)
    assert last_exc is not None
    raise last_exc


def call_anthropic(api_key: str, model: str, user_prompt: str) -> str:
    url = "https://api.anthropic.com/v1/messages"
    payload = {
        "model": model,
        "max_tokens": 2048,
        "temperature": 0,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": user_prompt}],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
        method="POST",
    )
    data = json.loads(_urlopen_with_retry(req, timeout=120).decode("utf-8"))
    blocks = data.get("content", [])
    texts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
    return "\n".join(texts)


def call_openai(api_key: str, model: str, user_prompt: str) -> str:
    url = "https://api.openai.com/v1/chat/completions"
    payload = {
        "model": model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    data = json.loads(_urlopen_with_retry(req, timeout=120).decode("utf-8"))
    choices = data.get("choices", [])
    if not choices:
        raise ValueError("OpenAI response contained no choices.")
    return str(choices[0].get("message", {}).get("content", ""))


def call_gemini(api_key: str, model: str, user_prompt: str) -> str:
    model_id = model.strip().removeprefix("models/")
    if not model_id:
        raise ValueError("Gemini model name must not be empty.")
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"{urllib.parse.quote(model_id, safe='')}:generateContent"
    )
    payload = {
        "systemInstruction": {
            "parts": [{"text": SYSTEM_PROMPT}],
        },
        "contents": [
            {
                "role": "user",
                "parts": [{"text": user_prompt}],
            }
        ],
        "generationConfig": {
            "temperature": 0,
            "responseMimeType": "application/json",
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    data = json.loads(_urlopen_with_retry(req, timeout=120).decode("utf-8"))
    candidates = data.get("candidates", [])
    if not candidates or not isinstance(candidates[0], dict):
        raise ValueError("Gemini response contained no candidates.")
    parts = candidates[0].get("content", {}).get("parts", [])
    texts = [
        p["text"]
        for p in parts
        if isinstance(p, dict) and isinstance(p.get("text"), str) and not p.get("thought")
    ]
    if not texts:
        raise ValueError("Gemini response candidate contained no text parts.")
    return "\n".join(texts)


def _write_outputs(markdown: str, output_path: str | None) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown, encoding="utf-8")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_file:
        with Path(summary_file).open("a", encoding="utf-8") as fh:
            fh.write("\n" + markdown + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Optional LLM semantic drift auditor.")
    parser.add_argument("--root", default=".", help="Repository root directory.")
    parser.add_argument("--base-ref", default="", help="Git base commit/ref.")
    parser.add_argument("--head-ref", default="HEAD", help="Git head commit/ref.")
    parser.add_argument(
        "--provider",
        choices=["auto", "anthropic", "openai", "gemini"],
        default="auto",
        help="LLM provider (default: auto-detect from API key env vars).",
    )
    parser.add_argument("--output-markdown", default="", help="Optional path to write Markdown report.")
    parser.add_argument(
        "--working-tree",
        action="store_true",
        help="Audit working tree changes (staged, unstaged, and untracked) instead of committed --head-ref.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Build context and print stats without calling API.")
    parser.add_argument("--require-key", action="store_true", help="Fail instead of skipping if no API key is set.")
    parser.add_argument(
        "--cache",
        default=os.environ.get("OPENSPEC_AUDIT_CACHE", ""),
        help="File of passing audit fingerprints; unchanged capabilities are not sent again (env: OPENSPEC_AUDIT_CACHE).",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    prompt_context, specs_checked = _collect_context(
        root,
        args.base_ref,
        args.head_ref,
        working_tree=args.working_tree,
    )

    if not specs_checked:
        msg = "Semantic drift audit skipped: no canonical specs or linked generated files changed.\n"
        print(msg.strip())
        _write_outputs(f"## Spec-as-Source Semantic Drift Audit: **SKIPPED**\n\n{msg}", args.output_markdown or None)
        return 0

    if args.dry_run:
        print(
            f"Dry run OK: {len(specs_checked)} spec(s) selected ({', '.join(specs_checked)}), "
            f"prompt length={len(prompt_context)} chars."
        )
        return 0

    provider, api_key = _detect_provider(args.provider)
    if not provider or not api_key:
        msg = (
            "Semantic drift audit skipped: none of `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `GEMINI_API_KEY` is configured."
        )
        if args.require_key:
            print(f"ERROR: {msg}", file=sys.stderr)
            return 1
        print(msg)
        _write_outputs(f"## Spec-as-Source Semantic Drift Audit: **SKIPPED**\n\n{msg}\n", args.output_markdown or None)
        return 0

    if provider == "anthropic":
        model = os.environ.get("ANTHROPIC_MODEL", "").strip() or DEFAULT_ANTHROPIC_MODEL
        call_fn = call_anthropic
    elif provider == "openai":
        model = os.environ.get("OPENAI_MODEL", "").strip() or DEFAULT_OPENAI_MODEL
        call_fn = call_openai
    else:
        model = os.environ.get("GEMINI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL
        call_fn = call_gemini

    cache_path = Path(args.cache).expanduser() if args.cache else None
    passed = _load_cache(cache_path)
    units = build_audit_units(root, args.base_ref, args.head_ref, working_tree=args.working_tree)
    audited: list[str] = []
    reused: list[str] = []
    summaries: list[str] = []
    findings: dict[str, list[str]] = {"missing_requirements": [], "contradictions": [], "unrequested_behavior": []}
    status = "PASS"

    for specs, prompt, content_digest in units:
        key = hashlib.sha256(f"{provider}\0{model}\0{content_digest}".encode("utf-8")).hexdigest()
        if key in passed:
            reused += specs
            continue
        try:
            parsed = extract_json_payload(call_fn(api_key, model, prompt))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
            print(f"ERROR: Semantic drift audit failed during {provider} call/parse: {exc}", file=sys.stderr)
            return 1
        audited += specs
        summaries.append(str(parsed["summary"]))
        for name in findings:
            findings[name] += parsed[name]
        if parsed["status"] == "PASS":
            passed[key] = {"specs": specs, "model": model}
            _save_cache(cache_path, passed)  # Saved at once, so a later failure or cancel keeps it.
        else:
            status = "FAIL"

    result: dict[str, object] = {
        "status": status,
        "summary": " ".join(summaries) or "Nothing changed since the last passing audit; no model call made.",
        **findings,
    }
    markdown = render_markdown_report(result, provider, model, audited, reused)
    print(markdown)
    _write_outputs(markdown, args.output_markdown or None)
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
