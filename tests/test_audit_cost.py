"""The semantic audit sends each unchanged capability to the model only once."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from openspec_guard import semantic_audit  # noqa: E402


def _verdict(status: str) -> str:
    return json.dumps({"status": status, "summary": status.lower()})


class TestAuditCost(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        self.cache = Path(self.tmp.name) / "cache" / "audit.json"
        self.root.mkdir()
        self._git("init", "-q")
        self._spec("alpha", "src/alpha.py", "src/Localizable.xcstrings")
        self._spec("beta", "src/beta.py")
        self._write("src/alpha.py", "ALPHA = 1\n")
        self._write("src/beta.py", "BETA = 1\n")
        self._write("src/Localizable.xcstrings", "CATALOG-ONE\n")
        self._commit()

    def _git(self, *args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.hooksPath=/dev/null", *args],
            cwd=self.root, check=True, capture_output=True,
        )

    def _write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _spec(self, name: str, *targets: str) -> None:
        lines = "".join(f"- `@generate` `{t}`\n" for t in targets)
        self._write(f"openspec/specs/{name}/spec.md", f"# {name}\n\n### Targets\n{lines}")

    def _commit(self) -> None:
        self._git("add", "-A")
        self._git("commit", "-qm", "c")

    def _audit(self, *replies, model: str = "m1", base: str = ""):
        """Run the audit; return (exit code, prompts sent)."""
        replies = list(replies) or [_verdict("PASS")] * 4
        sent: list[str] = []

        def fake(_key: str, _model: str, prompt: str) -> str:
            sent.append(prompt)
            reply = replies[len(sent) - 1]
            if isinstance(reply, Exception):
                raise reply
            return reply

        env = {"GEMINI_API_KEY": "k", "GEMINI_MODEL": model, "PATH": os.environ["PATH"]}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(semantic_audit, "call_gemini", fake):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                argv = ["x", "--root", str(self.root), "--cache", str(self.cache), "--base-ref", base]
                with mock.patch.object(sys, "argv", argv):
                    code = semantic_audit.main()
        return code, sent

    def test_unchanged_content_is_not_sent_again(self) -> None:
        self.assertEqual(len(self._audit()[1]), 2)
        self.assertEqual(self._audit(), (0, []))

    def test_only_the_changed_capability_is_sent(self) -> None:
        self._audit()
        self._write("src/beta.py", "BETA = 2\n")
        self._commit()
        _, sent = self._audit()
        self.assertEqual(len(sent), 1)
        self.assertIn("BETA = 2", sent[0])
        self.assertNotIn("ALPHA", sent[0])

    def test_change_past_the_truncation_limit_is_audited_again(self) -> None:
        big = "#" * (semantic_audit.MAX_FILE_CHARS + 10)
        self._write("src/beta.py", big + "1")
        self._commit()
        self._audit()
        self._write("src/beta.py", big + "2")
        self._commit()
        self.assertEqual(len(self._audit()[1]), 1)

    def test_failure_is_not_cached_but_passes_beside_it_are(self) -> None:
        self.assertEqual(self._audit(_verdict("PASS"), _verdict("FAIL"))[0], 1)
        code, sent = self._audit()
        self.assertEqual((code, len(sent)), (0, 1))
        self.assertIn("BETA", sent[0])

    def test_network_error_fails_and_keeps_earlier_passes(self) -> None:
        self.assertEqual(self._audit(_verdict("PASS"), urllib.error.URLError("down"))[0], 1)
        self.assertEqual(len(self._audit()[1]), 1)

    def test_another_model_audits_again(self) -> None:
        self._audit()
        self.assertEqual(len(self._audit(model="m2")[1]), 2)

    def test_damaged_cache_audits_again(self) -> None:
        for damage in ("{not json", "[]", '{"format": 99, "passed": {}}', '{"format": 1, "passed": 3}'):
            self.cache.parent.mkdir(exist_ok=True)
            self.cache.write_text(damage, encoding="utf-8")
            self.assertEqual(len(self._audit()[1]), 2, damage)

    def test_capabilities_sharing_a_file_are_audited_together(self) -> None:
        self._spec("beta", "src/beta.py", "src/alpha.py")
        self._commit()
        _, sent = self._audit()
        self.assertEqual(len(sent), 1)
        self.assertIn("# alpha", sent[0])
        self.assertIn("# beta", sent[0])

    def test_translation_catalogs_are_named_but_not_sent(self) -> None:
        _, sent = self._audit()
        self.assertNotIn("CATALOG-ONE", "".join(sent))
        self.assertIn("src/Localizable.xcstrings", sent[0])
        self._write("src/Localizable.xcstrings", "CATALOG-TWO\n")
        self._commit()
        self.assertEqual(self._audit(base="HEAD~1"), (0, []))

    def test_policy_can_send_everything(self) -> None:
        self._write("openspec/spec-policy.json", '{"semantic_audit_exclude": []}')
        self._commit()
        self.assertIn("CATALOG-ONE", "".join(self._audit()[1]))

    def test_malformed_exclude_setting_is_an_error(self) -> None:
        self._write("openspec/spec-policy.json", '{"semantic_audit_exclude": "src/*"}')
        self._commit()
        with self.assertRaises(ValueError):
            self._audit()

    def test_deleted_file_is_shown_and_audited_again(self) -> None:
        self._write("src/helper.py", "HELPER = 1\n")
        self._commit()
        self._audit()
        (self.root / "src/helper.py").unlink()
        self._write("src/beta.py", "BETA = 3\n")
        self._commit()
        _, sent = self._audit(base="HEAD~1")
        self.assertEqual(len(sent), 1)
        self.assertIn("-HELPER = 1", sent[0])


if __name__ == "__main__":
    unittest.main()
