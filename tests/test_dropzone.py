"""
ByteCheck Dropzone Regression Test Harness
Verifies Windows batch dropzone script (scripts/ByteCheck-Dropzone.bat)
for CRLF/ASCII integrity, drag-and-drop folder auditing, special characters
in paths, domain profile routing, and negative input handling.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DROPZONE_BAT = os.path.join(REPO_ROOT, "scripts", "ByteCheck-Scanner.bat")
CLEAN_EXAMPLE = os.path.join(REPO_ROOT, "examples", "demo-capstone-clean")
VULN_EXAMPLE = os.path.join(REPO_ROOT, "examples", "demo-capstone-vulnerable")


class TestByteCheckDropzone(unittest.TestCase):
    def test_dropzone_uses_crlf_and_pure_ascii(self):
        """Windows cmd.exe requires CRLF line endings and safe ASCII to avoid offset corruption."""
        with open(DROPZONE_BAT, "rb") as f:
            raw = f.read()

        crlf_count = raw.count(b"\r\n")
        lf_count = raw.count(b"\n")
        self.assertGreater(crlf_count, 20, "Dropzone batch file must contain CRLF line endings.")
        self.assertEqual(
            crlf_count,
            lf_count,
            "Dropzone batch file contains lone LF line endings that break cmd.exe parsing.",
        )
        self.assertTrue(
            raw.isascii(),
            "Dropzone batch file contains non-ASCII bytes that can corrupt OEM cmd.exe parsing.",
        )

    @unittest.skipUnless(sys.platform == "win32", "Windows cmd.exe execution test")
    def _run_dropzone(self, target_arg=None, stdin_text="\r\n"):
        env = os.environ.copy()
        env["BYTECHECK_NO_OPEN"] = "1"
        env["BYTECHECK_NO_PAUSE"] = "1"
        cmd = ["cmd", "/c", DROPZONE_BAT]
        if target_arg is not None:
            cmd.append(target_arg)
        return subprocess.run(
            cmd,
            input=stdin_text,
            text=True,
            capture_output=True,
            env=env,
            timeout=60,
        )

    @unittest.skipUnless(sys.platform == "win32", "Windows cmd.exe execution test")
    def test_dropzone_clean_project_with_special_chars_in_path(self):
        """Dragging a folder with spaces, '&', and '(v1)' must scan cleanly and create HTML report."""
        with tempfile.TemporaryDirectory() as tmp:
            tricky_dir = os.path.join(tmp, "Client App & Portal (v1)")
            shutil.copytree(CLEAN_EXAMPLE, tricky_dir)

            res = self._run_dropzone(tricky_dir, stdin_text="\n")
            combined = res.stdout + "\n" + res.stderr

            self.assertNotIn("is not recognized as an internal or external command", combined)
            self.assertNotIn("was unexpected at this time", combined)
            self.assertEqual(res.returncode, 0, f"Unexpected exit code {res.returncode}:\n{combined}")
            self.assertTrue(
                os.path.isfile(os.path.join(tricky_dir, "bytecheck_audit_report.html")),
                f"HTML report was not generated.\nOutput:\n{combined}",
            )

    @unittest.skipUnless(sys.platform == "win32", "Windows cmd.exe execution test")
    def test_dropzone_vulnerable_project_higher_ed_profile(self):
        """Selecting domain profile [3] (Higher Ed) must invoke higher_ed policy and generate report."""
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "vuln-app")
            shutil.copytree(VULN_EXAMPLE, target)

            res = self._run_dropzone(target, stdin_text="3\n")
            combined = res.stdout + "\n" + res.stderr

            self.assertNotIn("is not recognized as an internal or external command", combined)
            self.assertNotIn("invalid choice", combined.lower())
            self.assertIn("Enforced Domain Profile: higher_ed", combined)
            self.assertTrue(
                os.path.isfile(os.path.join(target, "bytecheck_audit_report.html")),
                f"HTML report was not generated.\nOutput:\n{combined}",
            )

    @unittest.skipUnless(sys.platform == "win32", "Windows cmd.exe execution test")
    def test_dropzone_empty_folder_is_accepted_as_directory(self):
        """An empty directory must not be misclassified as a file."""
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = os.path.join(tmp, "empty_project")
            os.makedirs(empty_dir)

            res = self._run_dropzone(empty_dir, stdin_text="\n")
            combined = res.stdout + "\n" + res.stderr

            self.assertNotIn("is a file, not a folder", combined)
            self.assertNotIn("is not recognized as an internal or external command", combined)

    @unittest.skipUnless(sys.platform == "win32", "Windows cmd.exe execution test")
    def test_dropzone_rejects_single_file_cleanly(self):
        """Dropping a single file instead of a folder should fail cleanly with guidance."""
        with tempfile.TemporaryDirectory() as tmp:
            single_file = os.path.join(tmp, "app.js")
            with open(single_file, "w", encoding="utf-8") as f:
                f.write("console.log('hi');\n")

            res = self._run_dropzone(single_file, stdin_text="")
            combined = res.stdout + "\n" + res.stderr

            self.assertEqual(res.returncode, 1)
            self.assertIn("is a file, not a folder", combined)

    @unittest.skipUnless(sys.platform == "win32", "Windows cmd.exe execution test")
    def test_dropzone_rejects_missing_path_cleanly(self):
        """Passing a nonexistent path should fail cleanly with an error message."""
        res = self._run_dropzone(r"C:\nonexistent_bytecheck_path_987654321", stdin_text="")
        combined = res.stdout + "\n" + res.stderr

        self.assertEqual(res.returncode, 1)
        self.assertIn("does not exist", combined)


if __name__ == "__main__":
    unittest.main()
