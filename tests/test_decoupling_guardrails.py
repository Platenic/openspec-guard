"""Decoupling and zero-dependency guardrails for openspec-guard."""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_TERMS = (
    "platenic-design-system",
    "platenic-ios-template",
    "platenic-macos-template",
    "platenic-dev",
    "Platenic/ruler",
    "Platenic/gauge",
    "PlatenicDesignSystem",
    "PlatenicSnapshotSupport",
    "sync_platenic_",
    "appstore_preflight",
    "design_system_lint",
    "DESIGN_SYSTEM_READ_TOKEN",
)

FORBIDDEN_TOOLCHAIN_TERMS = (
    "xcodebuild",
    "swift test",
)

FORBIDDEN_EXTENSIONS = (".swift", ".xcodeproj", ".xcworkspace")
FORBIDDEN_FILENAMES = ("Package.swift", "Podfile")


class TestDecouplingGuardrails(unittest.TestCase):
    def _tracked_files(self) -> list[Path]:
        res = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files"],
            text=True,
            capture_output=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return [REPO_ROOT / line for line in res.stdout.splitlines() if line]
        # Fallback before initial git add
        files: list[Path] = []
        for p in sorted(REPO_ROOT.rglob("*")):
            if not p.is_file():
                continue
            rel_parts = p.relative_to(REPO_ROOT).parts
            if ".git" in rel_parts or "__pycache__" in rel_parts or "dist" in rel_parts or "build" in rel_parts:
                continue
            if p.suffix in (".pyc", ".pyo"):
                continue
            files.append(p)
        return files

    def test_zero_runtime_dependencies(self) -> None:
        pyproject_path = REPO_ROOT / "pyproject.toml"
        text = pyproject_path.read_text(encoding="utf-8")
        if tomllib is not None:
            data = tomllib.loads(text)
            deps = data.get("project", {}).get("dependencies", [])
            self.assertEqual(deps, [], f"openspec-guard must have zero runtime dependencies, found: {deps}")
        else:
            match = re.search(r"(?m)^dependencies\s*=\s*\[(.*?)\]", text, re.DOTALL)
            self.assertIsNotNone(match, "Expected dependencies = [] in pyproject.toml")
            assert match is not None
            self.assertEqual(match.group(1).strip(), "", f"Expected empty dependencies, found: {match.group(1)}")

    def test_no_downstream_platenic_coupling(self) -> None:
        self_path = Path(__file__).resolve()
        violations: list[str] = []
        for path in self._tracked_files():
            if path.resolve() == self_path or not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            try:
                content = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for term in FORBIDDEN_TERMS:
                if term in content:
                    violations.append(f"{rel}: contains forbidden coupling reference {term!r}")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_no_apple_or_swift_files_or_toolchain_references(self) -> None:
        violations: list[str] = []
        for path in self._tracked_files():
            if not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            if path.name in FORBIDDEN_FILENAMES or path.suffix in FORBIDDEN_EXTENSIONS:
                violations.append(f"{rel}: forbidden platform-specific file")
            if rel.startswith(("src/", ".github/workflows/")):
                try:
                    content = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
                for term in FORBIDDEN_TOOLCHAIN_TERMS:
                    if term in content:
                        violations.append(f"{rel}: contains forbidden toolchain reference {term!r}")
        self.assertEqual(violations, [], "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
