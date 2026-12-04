"""Release archive checks with small source-only payloads."""

import io
import tarfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.release_candidate import OfflinePage, source_archive, verify_archive
from scripts.release_inventory import ROOT, acceptable, project_license


class ReleaseArchiveTests(unittest.TestCase):
    def test_archive_is_deterministic_and_matches_tracked_content(self):
        self.assertTrue(acceptable("LICENSE"))
        source = {"src/mod.py": (0o644, b"def sample():\n    return 1\n"), "README.md": (0o644, b"Sample\n"),
                  "LICENSE": (0o644, (ROOT / "LICENSE").read_bytes())}
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "source.tar.gz"
            archive.write_bytes(source_archive(source))
            self.assertEqual(archive.read_bytes(), source_archive(dict(reversed(list(source.items())))))
            verify_archive(archive, source)
            with tarfile.open(archive) as packed:
                self.assertIn("binarylab-1.0.0rc1/LICENSE", packed.getnames())
            with self.assertRaisesRegex(ValueError, "differs"):
                verify_archive(archive, source | {"README.md": (0o644, b"Other\n")})

    def test_project_license_is_read_from_the_packaged_source(self):
        legacy = {"pyproject.toml": (0o644, b"[project]\nname = 'binarylab'\n")}
        licensed = {"pyproject.toml": (0o644, (ROOT / "pyproject.toml").read_bytes()),
                    "LICENSE": (0o644, (ROOT / "LICENSE").read_bytes())}
        self.assertIsNone(project_license(legacy))
        self.assertEqual(project_license(licensed), "MIT")
        with self.assertRaisesRegex(ValueError, "inventory disagree"):
            project_license({"pyproject.toml": licensed["pyproject.toml"]})

    def test_archive_rejects_links_and_extra_paths(self):
        prefix = "binarylab-1.0.0rc1/"
        with TemporaryDirectory() as directory:
            path = Path(directory) / "source.tar.gz"
            for name, mode in ((prefix + "README.md", tarfile.SYMTYPE), (prefix + "README.md", tarfile.LNKTYPE),
                               (prefix + "../README.md", tarfile.REGTYPE), ("/README.md", tarfile.REGTYPE)):
                with self.subTest(name=name, mode=mode):
                    with tarfile.open(path, "w:gz") as archive:
                        entry = tarfile.TarInfo(name)
                        entry.type = mode
                        entry.size = 0
                        archive.addfile(entry, io.BytesIO())
                    with self.assertRaisesRegex(ValueError, "outside"):
                        verify_archive(path, {"README.md": (0o644, b"")})

    def test_private_artifacts_and_active_report_elements_are_excluded(self):
        for path in ("workspace/fixtures/elf/target", "fixtures/mystery.exe", "docs/../docs/file.md",
                     "src//module.py", "/docs/file.md", "configs/.env"):
            self.assertFalse(acceptable(path))
        for markup in ('<script type="text/plain">probe</script>', '<a href="https://example.invalid">probe</a>'):
            with self.assertRaises(ValueError):
                OfflinePage().feed(markup)
        OfflinePage().feed("<p>Project-authored educational sample.</p>")
